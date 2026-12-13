using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Text;

namespace ScriptHookVI.Net;

/// <summary>What the native host (shvi_dotnet.asi) hands the managed side. Must match runtimes/dotnet/host/dotnet_plugin.cpp.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HostTable
{
    public delegate* unmanaged<byte*, void> Log;
    public delegate* unmanaged<int, byte*, NetRequest*, void> RegisterScript;
}

/// <summary>Loads the script assemblies from <c>shvi\scripts</c> and runs their scripts. Entry points for the native host.</summary>
internal static unsafe class Host
{
    private static HostTable* _table;
    private static string _dir = "";
    private static int _nextId = 1;
    private static readonly Dictionary<int, ScriptThread> Threads = new();
    private static readonly Dictionary<string, LoadedFile> Files = new(StringComparer.OrdinalIgnoreCase);
    private static bool _reload = true;
    private static readonly object LogLock = new();

    private sealed class LoadedFile
    {
        public ScriptContext? Context;
        public DateTime Stamp;
        public List<ScriptThread> Threads = new();
        public bool RetryRead;
        public bool Stopping;
    }

    private sealed class ScriptContext : AssemblyLoadContext
    {
        private readonly string _folder;
        public ScriptContext(string path) : base(Path.GetFileNameWithoutExtension(path), isCollectible: true) { _folder = Path.GetDirectoryName(path) ?? ""; }

        protected override Assembly? Load(AssemblyName name)
        {
            if (name.Name == typeof(Script).Assembly.GetName().Name) return typeof(Script).Assembly;  // one shared copy: Script types must match
            string p = Path.Combine(_folder, name.Name + ".dll");
            return File.Exists(p) ? LoadFromStream(new MemoryStream(File.ReadAllBytes(p))) : null;  // from memory: the file stays free to rebuild
        }
    }

    internal static void Log(string text)
    {
        if (_table is null) return;
        lock (LogLock)
        {
            byte[] b = Encoding.UTF8.GetBytes(text + "\0");
            fixed (byte* p = b) _table->Log(p);
        }
    }

    [UnmanagedCallersOnly]
    public static int Initialize(HostTable* table, byte* scriptsDir, int hotReload)
    {
        _table = table;
        _dir = Marshal.PtrToStringUTF8((IntPtr)scriptsDir) ?? "";
        _reload = hotReload != 0;
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log("unhandled exception: " + e.ExceptionObject);
        TaskScheduler_UnobservedLog();
        return 0;
    }

    private static void TaskScheduler_UnobservedLog() =>
        System.Threading.Tasks.TaskScheduler.UnobservedTaskException += (_, e) => { Log("unobserved task error: " + e.Exception.GetBaseException().Message); e.SetObserved(); };

    /// <summary>Called by the supervisor fiber about once a second: starts new scripts, restarts changed ones, stops removed ones.</summary>
    [UnmanagedCallersOnly]
    public static int Scan()
    {
        try { ScanCore(); return Threads.Count; }
        catch (Exception e) { Log("scan failed: " + e); return -1; }
    }

    private static IEnumerable<string> Discover()
    {
        if (!Directory.Exists(_dir)) yield break;
        foreach (string f in Directory.EnumerateFiles(_dir, "*.dll"))
            if (!Path.GetFileName(f).Equals("ScriptHookVI.Net.dll", StringComparison.OrdinalIgnoreCase)) yield return f;  // a script project may copy the runtime next to itself
        foreach (string d in Directory.EnumerateDirectories(_dir))
        {
            string name = Path.GetFileName(d);
            foreach (string cand in new[] { Path.Combine(d, name + ".dll"), Path.Combine(d, "main.dll") })
                if (File.Exists(cand)) { yield return cand; break; }
        }
    }

    private static void ScanCore()
    {
        var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string path in Discover())
        {
            present.Add(path);
            DateTime stamp = File.GetLastWriteTimeUtc(path);
            if (Files.TryGetValue(path, out var lf) && !lf.RetryRead)
            {
                if (lf.Stopping) { if (lf.Threads.TrueForAll(t => t.IsFinished)) Release(path, lf, restart: true); continue; }
                if (_reload && stamp != lf.Stamp) { Stop(lf); Log($"{Path.GetFileName(path)} changed: restarting"); }
                continue;
            }
            Start(path, stamp, lf);
        }
        foreach (string path in new List<string>(Files.Keys))
        {
            var lf = Files[path];
            if (!present.Contains(path) && !lf.Stopping) { Stop(lf); Log($"{Path.GetFileName(path)} removed"); }
            if (lf.Stopping && lf.Threads.TrueForAll(t => t.IsFinished) && !present.Contains(path)) Release(path, lf, restart: false);
        }
    }

    private static void Stop(LoadedFile lf)
    {
        lf.Stopping = true;
        foreach (var t in lf.Threads) t.AbortRequested = true;
    }

    private static void Release(string path, LoadedFile lf, bool restart)
    {
        foreach (var t in lf.Threads) { Threads.Remove(t.Id); }
        lf.Threads.Clear();
        Files.Remove(path);
        var ctx = lf.Context;
        lf.Context = null;
        ctx?.Unload();
        if (restart && File.Exists(path)) Start(path, File.GetLastWriteTimeUtc(path));
    }

    private static void Start(string path, DateTime stamp, LoadedFile? pending = null)
    {
        string file = Path.GetFileName(path);
        var lf = pending ?? new LoadedFile();
        if (pending is null) Files.Add(path, lf);
        lf.Stamp = stamp;
        lf.RetryRead = false;
        try
        {
            byte[] image = File.ReadAllBytes(path);
            lf.Context = new ScriptContext(path);
            Assembly asm = lf.Context.LoadFromStream(new MemoryStream(image));
            Type[] types;
            try { types = asm.GetTypes(); }
            catch (ReflectionTypeLoadException e) { types = Array.FindAll(e.Types, t => t is not null)!; Log($"{file}: some types did not load: {e.LoaderExceptions.Length} error(s)"); }
            int found = 0;
            foreach (Type t in types)
            {
                if (!typeof(Script).IsAssignableFrom(t) || t.IsAbstract || !t.IsPublic || t.GetConstructor(Type.EmptyTypes) is null) continue;
                int id = _nextId++;
                string name = types.Length > 1 || found > 0 ? $"{file}:{t.Name}" : file;
                var thread = new ScriptThread(id, name, t) { };
                Threads[id] = thread;
                lf.Threads.Add(thread);
                thread.Start();
                byte[] nb = Encoding.UTF8.GetBytes(name + "\0");
                fixed (byte* np = nb) _table->RegisterScript(id, np, thread.Request);
                found++;
            }
            if (found == 0) Log($"{file}: no public Script class with a default constructor");
        }
        // Only retry sharing and lock violations on the entry DLL, before any script can start.
        catch (IOException e) when (lf.Context is null && (e.HResult & 0xffff) is 32 or 33)
        {
            lf.RetryRead = true;
            if (pending is null) Log($"{file}: file is locked, will retry on the next scan");
        }
        catch (Exception e)
        {
            Log($"{file}: could not load: {e.GetType().Name}: {e.Message}");
        }
    }

    /// <summary>Game thread: runs script <paramref name="id"/> until its next request. 0 = a request is waiting, 1 = the script ended, 2 = it did not answer.</summary>
    [UnmanagedCallersOnly]
    public static int Resume(int id) => Threads.TryGetValue(id, out var t) ? t.Resume() : ScriptThread.Finished;

    [UnmanagedCallersOnly]
    public static void Abort(int id) { if (Threads.TryGetValue(id, out var t)) t.AbortRequested = true; }

    /// <summary>The plugin is unloading (or the online guard latched): every script is told to stop.</summary>
    [UnmanagedCallersOnly]
    public static void Shutdown()
    {
        foreach (var t in Threads.Values) t.AbortRequested = true;
        _reload = false;
    }
}
