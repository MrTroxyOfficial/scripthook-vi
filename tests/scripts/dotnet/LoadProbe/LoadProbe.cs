using ScriptHookVI.Net;

public sealed class LoadProbe : Script
{
    protected override void Run() => Log("loaded " + Filename);
}
