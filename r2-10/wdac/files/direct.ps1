$ErrorActionPreference = 'Continue'
"UNTRUSTED_SESSION=$($ExecutionContext.SessionState.LanguageMode)"
try { [IO.File]::WriteAllText([Environment]::GetEnvironmentVariable('MK'), 'untrusted-file') ; 'UNTRUSTED_WROTE' } catch { 'UNTRUSTED_REFUSED ' + $_.Exception.Message }
