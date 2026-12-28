@echo off
curl.exe -sS -o "C:\eop425r4\out\response-plain.json" -w "%%{http_code}" -X POST "http://127.0.0.1:16601/metadata/set" -H "Content-Type: application/json" --data-binary "@C:\eop425r4\out\body-plain.json" > "C:\eop425r4\out\status-plain.txt" 2> "C:\eop425r4\out\err-plain.txt"
