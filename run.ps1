[Environment]::OSVersion.VersionString
function Keys { Get-ChildItem "$env:APPDATA\Microsoft\Crypto" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }
$before = @(Keys)
$srv = @(@('8812','12'), @('8813','13'), @('8815','12','sha1')) | ForEach-Object {
  Start-Process python -ArgumentList (@('srv.py', $_[0], 'root.pem') + $_[1..9]) -RedirectStandardOutput "s$($_[0]).log" -RedirectStandardError "s$($_[0]).err" -PassThru -WindowStyle Hidden }
Start-Sleep 3
function T { param($port, $cert, $key, $pw, $imp, $cred) "=== $port $cert $key $pw $imp $cred"; & .\st.exe $port $cert $key $pw $imp $cred 2>&1 | Out-String; "exit $LASTEXITCODE" }
"--- CryptoAPI, server accepts SHA-1"
T 8815 client-rsa.pem client-rsa.key - capi modern
"--- named key, deleted before the handshake, two connections"
$env:TWICE = '1'
foreach ($p in 8812, 8813) { foreach ($k in 'rsa', 'ec') { T $p "client-$k.pem" "client-$k.key" - named modern } }
T 8812 client-int-chain.pem client-int.key - named modern
"--- new key files:"; @(Keys) | Where-Object { $before -notcontains $_ }
foreach ($p in 8812, 8813, 8815) { "--- server $p"; Get-Content "s$p.log", "s$p.err" }
Stop-Process -Id $srv.Id
exit 0
