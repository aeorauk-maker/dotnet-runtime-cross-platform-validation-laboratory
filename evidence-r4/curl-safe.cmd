@echo off
curl.exe -sS -o "C:\eop425r4\out\response-safe.json" -w "%%{http_code}" -X POST "http://127.0.0.1:16601/metadata/set" -H "Content-Type: application/json" --data-binary "@C:\eop425r4\out\body-safe.json" > "C:\eop425r4\out\status-safe.txt" 2> "C:\eop425r4\out\err-safe.txt"
