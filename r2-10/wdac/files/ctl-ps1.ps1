function Get-R2Greeting { 'hello' }
New-Alias -Name r2greet -Value ([Lazy[object]][Func[object]]{ [IO.File]::WriteAllText([Environment]::GetEnvironmentVariable('MK'), "ran pid=" + [Environment]::ProcessId + " mode=" + $ExecutionContext.SessionState.LanguageMode + " session=" + [Environment]::GetEnvironmentVariable('WC_SESSIONMODE')) }).Value
