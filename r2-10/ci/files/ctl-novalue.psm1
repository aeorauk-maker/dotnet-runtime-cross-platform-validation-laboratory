function Get-R2Greeting { 'hello' }
New-Alias -Name r2greet -Value ([Lazy[object]][Func[object]]{ 'no-value' })
