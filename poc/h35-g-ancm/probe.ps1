# H35 G-lane inert loopback probe: ANCM V2 out-of-process request-framing hop.
# Raw request bytes only; loopback only; bounded reads; no files; no secrets.
param([int]$Port = 8099)

function Esc([string]$t) {
    if ($null -eq $t) { return '' }
    return $t.Replace("`r", '\r').Replace("`n", '\n')
}

function Read-Response($client, [int]$idleMs = 1200, [int]$deadlineSec = 14) {
    $stream = $client.GetStream()
    $ms = New-Object IO.MemoryStream
    $buf = New-Object byte[] 8192
    $start = [DateTime]::UtcNow
    $deadline = $start.AddSeconds($deadlineSec)
    $lastData = [DateTime]::UtcNow
    $closed = $false
    $first = -1
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($stream.DataAvailable) {
            $n = $stream.Read($buf, 0, $buf.Length)
            if ($n -le 0) { $closed = $true; break }
            if ($first -lt 0) { $first = [int]([DateTime]::UtcNow - $start).TotalMilliseconds }
            $ms.Write($buf, 0, $n)
            $lastData = [DateTime]::UtcNow
        }
        else {
            if (([DateTime]::UtcNow - $lastData).TotalMilliseconds -ge $idleMs) { break }
            Start-Sleep -Milliseconds 20
        }
    }
    return @{
        Bytes   = $ms.ToArray()
        Closed  = $closed
        FirstMs = $first
        Elapsed = [int]([DateTime]::UtcNow - $start).TotalMilliseconds
    }
}

function Show-Response([string]$label, $r) {
    $raw = [Text.Encoding]::ASCII.GetString($r.Bytes)
    $idx = $raw.IndexOf("`r`n`r`n")
    $respHead = if ($idx -ge 0) { $raw.Substring(0, $idx) } else { $raw }
    $status = ($respHead -split "`r`n")[0]
    $app = ''
    $m = [regex]::Match($raw, 'PROBE [^\r\n]*')
    if ($m.Success) { $app = $m.Value }
    elseif ($raw -match 'VERSION [^\r\n]*') { $app = $Matches[0] }
    Write-Host "  ${label}_STATUS=$(Esc $status)"
    Write-Host "  ${label}_RESP_LEN=$($r.Bytes.Length)"
    Write-Host "  ${label}_FIRSTBYTE_MS=$($r.FirstMs)"
    Write-Host "  ${label}_ELAPSED_MS=$($r.Elapsed)"
    Write-Host "  ${label}_CLOSED=$($r.Closed)"
    Write-Host "  ${label}_APP=$(Esc $app)"
    if ($r.Bytes.Length -gt 0 -and $app -eq '') {
        $head = Esc $respHead
        if ($head.Length -gt 500) { $head = $head.Substring(0, 500) + '..' }
        Write-Host "  ${label}_HEAD=$head"
        $bodyText = [Text.Encoding]::ASCII.GetString($r.Bytes)
        $bodyOnly = if ($idx -ge 0) { $bodyText.Substring($idx + 4) } else { '' }
        $bodyOnly = (Esc $bodyOnly)
        if ($bodyOnly.Length -gt 400) { $bodyOnly = $bodyOnly.Substring(0, 400) + '..' }
        Write-Host "  ${label}_BODY=$bodyOnly"
    }
}

function Send-Arm([string]$name, [string]$teHeaders, [string]$clLine, [string]$wireBody, [switch]$PipeVersion) {
    $client = New-Object Net.Sockets.TcpClient
    $client.NoDelay = $true
    $client.Connect('127.0.0.1', $Port)
    $stream = $client.GetStream()

    $head = "POST /probe?m=$name HTTP/1.1`r`nHost: 127.0.0.1:$Port`r`n" + $teHeaders + $clLine + "`r`n"
    $bytes = [Text.Encoding]::ASCII.GetBytes($head) + [Text.Encoding]::ASCII.GetBytes($wireBody)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()

    $r1 = Read-Response $client
    Write-Host "ARM=$name WIRE_HEAD=$(Esc $head)"
    Show-Response 'R1' $r1

    $pipe = 'not-requested'
    if ($PipeVersion) {
        if ($r1.Closed) {
            $pipe = 'SKIPPED-server-closed'
        }
        else {
            try {
                $req2 = [Text.Encoding]::ASCII.GetBytes("GET /version?m=pipe2 HTTP/1.1`r`nHost: 127.0.0.1:$Port`r`n`r`n")
                $stream.Write($req2, 0, $req2.Length)
                $stream.Flush()
                $r2 = Read-Response $client
                Write-Host "  PIPE2_BYTES=$($r2.Bytes.Length) PIPE2_FIRSTBYTE_MS=$($r2.FirstMs) PIPE2_CLOSED=$($r2.Closed)"
                $raw2 = [Text.Encoding]::ASCII.GetString($r2.Bytes)
                $st2 = if ($raw2.Length -gt 0) { (($raw2 -split "`r`n")[0]) } else { 'none' }
                $pipe = "RX[$st2] LEN=$($r2.Bytes.Length)"
            }
            catch { $pipe = 'ERR:' + $_.Exception.GetType().Name }
        }
    }
    Write-Host "  PIPE2=$pipe"
    try { $client.Close() } catch { }
}

# Wire bodies. Chunk size 0xA = 10 decoded bytes "0123456789".
$chunked10 = "A`r`n0123456789`r`n0`r`n`r`n"

# 1. control: plain Content-Length body
Send-Arm 'A1_benign_cl10' "" "Content-Length: 10`r`n" "0123456789"
# 2. control: canonical TE chunked
Send-Arm 'A2_chunked' "Transfer-Encoding: chunked`r`n" "" $chunked10
# 3. canonical CL+TE: which header does ANCM forward, and what body does Kestrel read?
Send-Arm 'A3_chunked_cl5' "Transfer-Encoding: chunked`r`n" "Content-Length: 5`r`n" $chunked10
# 4. canonical CL+TE with CL equal to the decoded length
Send-Arm 'A4_chunked_cl10' "Transfer-Encoding: chunked`r`n" "Content-Length: 10`r`n" $chunked10
# 5. RFC 9110 empty list element, no CL
Send-Arm 'A5_chunked_comma' "Transfer-Encoding: chunked,`r`n" "" $chunked10
# 6. empty list element + CL (the 10.0.16 in-process divergence shape)
Send-Arm 'A6_chunked_comma_cl5' "Transfer-Encoding: chunked,`r`n" "Content-Length: 5`r`n" $chunked10
# 7. empty list element + CL: 0 (ANCM reads zero body bytes; Kestrel expects chunked)
Send-Arm 'A7_chunked_comma_cl0' "Transfer-Encoding: chunked,`r`n" "Content-Length: 0`r`n" $chunked10
# 8. canonical TE + CL: 0 (same zero-byte shape without the list quirk)
Send-Arm 'A8_chunked_cl0' "Transfer-Encoding: chunked`r`n" "Content-Length: 0`r`n" $chunked10
# 9. canonical CL+TE then a second request on the same client connection
Send-Arm 'A9_chunked_cl5_pipe' "Transfer-Encoding: chunked`r`n" "Content-Length: 5`r`n" $chunked10 -PipeVersion
# 10. empty list element + CL then a second request on the same client connection
Send-Arm 'A10_comma_cl5_pipe' "Transfer-Encoding: chunked,`r`n" "Content-Length: 5`r`n" $chunked10 -PipeVersion

# 11. legal non-canonical list ending in chunked, no CL: does WinHTTP still chunk-encode?
Send-Arm 'A11_gzip_chunked' "Transfer-Encoding: gzip, chunked`r`n" "" $chunked10

# 12. same header, but the decoded body itself is chunked framing that ends the body
#     early and starts a second backend request. If ANCM forwards this body raw while
#     the header says chunked, Kestrel will parse the extra bytes as a new request.
$smuggle = "0`r`n`r`nGET /probe?m=smuggled HTTP/1.1`r`nHost: 127.0.0.1`r`nContent-Length: 0`r`n`r`n"
$smuggleWire = ('{0:X}' -f $smuggle.Length) + "`r`n" + $smuggle + "`r`n0`r`n`r`n"
Write-Host "SMUGGLE_PAYLOAD_LEN=$($smuggle.Length)"
Send-Arm 'A12_gzip_chunked_smuggle' "Transfer-Encoding: gzip, chunked`r`n" "" $smuggleWire

# 13-15. service health after the hostile framing arms (fresh connections)
foreach ($i in 1..3) {
    $client = New-Object Net.Sockets.TcpClient
    $client.NoDelay = $true
    $client.Connect('127.0.0.1', $Port)
    $stream = $client.GetStream()
    $req = [Text.Encoding]::ASCII.GetBytes("GET /version?m=post$i HTTP/1.1`r`nHost: 127.0.0.1:$Port`r`nConnection: close`r`n`r`n")
    $stream.Write($req, 0, $req.Length)
    $stream.Flush()
    $r = Read-Response $client
    Write-Host "ARM=POST$i"
    Show-Response 'P' $r
    try { $client.Close() } catch { }
}

Write-Host 'PROBE-DONE'
