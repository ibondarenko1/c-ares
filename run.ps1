[Environment]::OSVersion.VersionString
function Keys { Get-ChildItem "$env:APPDATA\Microsoft\Crypto" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }
$before = @(Keys)
$srv = @(@('8812','12'), @('8813','13'), @('8815','12','sha1')) | ForEach-Object {
  Start-Process python -ArgumentList (@('srv.py', $_[0], 'root.pem') + $_[1..9]) -RedirectStandardOutput "s$($_[0]).log" -RedirectStandardError "s$($_[0]).err" -PassThru -WindowStyle Hidden }
Start-Sleep 3
$names = @{ 8812 = 'TLS 1.2'; 8813 = 'TLS 1.3'; 8815 = 'TLS 1.2, SHA-1 accepted' }
function Result($out) {
  $hello = @($out | Select-String "DATA 'hello" ).Count
  if ($hello) { return "works, connections: $hello" }
  $l = @($out | Where-Object { $_ -match '^(import|acquire client|ISC\(client\))' -and $_ -notmatch '000000(00|00 out)|00090312' })
  if ($l) { $l[-1] } else { $out | Select-Object -Last 1 } }
function T($what, $port, $cert, $key, $pw, $imp, $cred = 'modern') {
  $out = & .\st.exe $port $cert $key $pw $imp $cred 2>&1
  '{0,-52} {1,-24} {2}' -f $what, $names[$port], (Result $out) }
foreach ($p in 8812, 8813, 8815) {
  foreach ($k in 'rsa', 'ec') {
    T "NCryptImportKey without a name, $k" $p "client-$k.pem" "client-$k.key" - ncrypt
    T "PFX with PKCS12_NO_PERSIST_KEY, $k" $p "client-$k.pfx" - secret pfx }
  T 'PFX with PKCS12_NO_PERSIST_KEY, rsa, CNG' $p client-rsa-ksp.pfx - secret pfx
  T 'CryptImportKey with CRYPT_VERIFYCONTEXT, rsa' $p client-rsa.pem client-rsa.key - capi }
T 'NCryptImportKey without a name, rsa, SCHANNEL_CRED' 8812 client-rsa.pem client-rsa.key - ncrypt legacy
T 'NCryptImportKey without a name, ec, SCHANNEL_CRED' 8812 client-ec.pem client-ec.key - ncrypt legacy
$env:TWICE = '1'
foreach ($p in 8812, 8813) { foreach ($k in 'rsa', 'ec') {
  T "named key, deleted after AcquireCredentials, $k" $p "client-$k.pem" "client-$k.key" - named } }
T 'the same, certificate of an intermediate CA' 8812 client-int-chain.pem client-int.key - named
certutil -user -addstore CA inter.pem | Out-Null
T 'the same, intermediate CA in the store of the user' 8812 client-int-chain.pem client-int.key - named
"key files left: " + @(Keys | Where-Object { $before -notcontains $_ }).Count
& "$env:SystemRoot\System32\curl.exe" --version | Select-Object -First 1
foreach ($p in 8812, 8813, 8815) { foreach ($k in 'rsa', 'ec') {
  $o = & "$env:SystemRoot\System32\curl.exe" -sS --http0.9 -m 5 -k --cert "client-$k.pfx:secret" --cert-type P12 "https://127.0.0.1:$p/" 2>&1 | Out-String
  '{0,-52} {1,-24} {2}' -f "curl --cert client-$k.pfx", $names[$p], ($o -replace '\s+', ' ') } }
"--- the server certificate when the server has asked for one of the client"
& .\st.exe 8813 client-ec.pem client-ec.key - named modern | Select-String 'asks for' | Select-Object -First 1
foreach ($p in 8812, 8813, 8815) { "--- server $p"; Get-Content "s$p.log" | Group-Object | ForEach-Object { "$($_.Count)x $($_.Name)" } }
Stop-Process -Id $srv.Id
exit 0
