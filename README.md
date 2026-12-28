# AndroidContextGenerator

    # Full export (modules/*.md, index, manifest)
    dotnet run -- C:\src\MyAndroidApp C:\src\MyAndroidApp\claude-context

    # One task: TASK_CONTEXT.md
    dotnet run -- C:\src\MyAndroidApp C:\out LoginActivity.kt login --max=60000

    # With Oracle objects (PowerShell)
    $env:ORA_CONN = "Data Source=...;User Id=...;Password=...;"
    dotnet run -- C:\src\MyAndroidApp C:\out PROC:PKG.NAME TABLE:NAME
