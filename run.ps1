[Environment]::OSVersion.VersionString
(Get-CimInstance Win32_OperatingSystem).Caption
function Keys { Get-ChildItem "$env:APPDATA\Microsoft\Crypto" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }
$before = @(Keys)
$s12 = Start-Process python -ArgumentList 'srv.py','8812','root.pem','12' -RedirectStandardOutput s12.log -RedirectStandardError s12.err -PassThru -WindowStyle Hidden
$s13 = Start-Process python -ArgumentList 'srv.py','8813','root.pem','13' -RedirectStandardOutput s13.log -RedirectStandardError s13.err -PassThru -WindowStyle Hidden
$s1x = Start-Process python -ArgumentList 'srv.py','8814','root.pem','any' -RedirectStandardOutput s1x.log -RedirectStandardError s1x.err -PassThru -WindowStyle Hidden
Start-Sleep 3
function T { param($port, $cert, $key, $pw, $imp, $cred) "=== $port $cert $key $pw $imp $cred"; & .\st.exe $port $cert $key $pw $imp $cred 2>&1 | Out-String; "exit $LASTEXITCODE" }
foreach ($p in 8812, 8813) {
  T $p client-rsa.pem client-rsa.key - capi modern
  T $p client-rsa.pfx - secret pfx modern
  T $p client-rsa-csp.pfx - secret pfx modern
  T $p client-rsa-ksp.pfx - secret pfx modern
  T $p client-ec.pfx - secret pfx modern
  T $p client-rsa.pem client-rsa.key - named modern
  T $p client-ec.pem client-ec.key - named modern
}
T 8812 client-rsa.pem client-rsa.key - capi legacy
T 8812 client-rsa-csp.pfx - secret pfx legacy
$env:NO13 = 1
T 8812 client-rsa.pem client-rsa.key - capi modern
T 8814 client-rsa.pem client-rsa.key - capi modern
Remove-Item Env:NO13
T 8814 client-rsa.pem client-rsa.key - capi modern
"--- new key files:"; @(Keys) | Where-Object { $before -notcontains $_ }
"--- curl"
& "$env:SystemRoot\System32\curl.exe" --version
foreach ($p in 8812, 8813) { foreach ($f in 'client-rsa.pfx', 'client-rsa-csp.pfx', 'client-rsa-ksp.pfx', 'client-ec.pfx') {
  "=== curl $p $f"; & "$env:SystemRoot\System32\curl.exe" -sv --http0.9 -m 5 -k --cert "${f}:secret" --cert-type P12 "https://127.0.0.1:$p/" 2>&1 | Out-String } }
"--- 1.2 server"; Get-Content s12.log, s12.err
"--- 1.3 server"; Get-Content s13.log, s13.err
"--- any server"; Get-Content s1x.log, s1x.err
Stop-Process -Id $s12.Id, $s13.Id, $s1x.Id
exit 0
