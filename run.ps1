[Environment]::OSVersion.VersionString
function Keys { Get-ChildItem "$env:APPDATA\Microsoft\Crypto" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }
$before = @(Keys)
$srv = @(@('8812','12'), @('8813','13'), @('8814','any'), @('8815','12','sha1')) | ForEach-Object {
  Start-Process python -ArgumentList (@('srv.py', $_[0], 'root.pem') + $_[1..9]) -RedirectStandardOutput "s$($_[0]).log" -RedirectStandardError "s$($_[0]).err" -PassThru -WindowStyle Hidden }
Start-Sleep 3
function T { param($port, $cert, $key, $pw, $imp, $cred) "=== $port $cert $key $pw $imp $cred prov=$env:PROV sign=$env:SIGN keep=$env:KEEP"; & .\st.exe $port $cert $key $pw $imp $cred 2>&1 | Out-String; "exit $LASTEXITCODE" }
foreach ($prov in 24, 12, 1) { foreach ($sign in '', '1') { $env:PROV = $prov; $env:SIGN = $sign
  foreach ($p in 8812, 8815) { T $p client-rsa.pem client-rsa.key - capi modern } } }
Remove-Item Env:PROV; Remove-Item Env:SIGN -ErrorAction SilentlyContinue
T 8815 client-rsa.pfx - secret pfx modern
T 8815 client-rsa-csp.pfx - secret pfx modern
foreach ($keep in '', '1') { $env:KEEP = $keep
  foreach ($p in 8812, 8813) { foreach ($k in 'rsa', 'ec') { T $p "client-$k.pem" "client-$k.key" - named modern } } }
Remove-Item Env:KEEP -ErrorAction SilentlyContinue
"--- new key files:"; @(Keys) | Where-Object { $before -notcontains $_ }
foreach ($f in 'client-rsa.pfx', 'client-rsa-csp.pfx') {
  "=== curl 8815 $f"; & "$env:SystemRoot\System32\curl.exe" -sv --http0.9 -m 5 -k --cert "${f}:secret" --cert-type P12 "https://127.0.0.1:8815/" 2>&1 | Out-String }
foreach ($p in 8812, 8813, 8814, 8815) { "--- server $p"; Get-Content "s$p.log", "s$p.err" }
Stop-Process -Id $srv.Id
exit 0
