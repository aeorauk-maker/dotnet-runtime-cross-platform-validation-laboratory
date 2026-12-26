$ErrorActionPreference = 'Continue'
[IO.File]::WriteAllText([Environment]::GetEnvironmentVariable('MK'), 'liveness mode=' + $ExecutionContext.SessionState.LanguageMode)
