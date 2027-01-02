[Environment]::OSVersion.VersionString
(Get-CimInstance Win32_OperatingSystem).Caption
function Keys { Get-ChildItem "$env:APPDATA\Microsoft\Crypto" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }
$before = @(Keys)
$s12 = Start-Process python -ArgumentList 'srv.py','8812','root.pem','12' -RedirectStandardOutput s12.log -RedirectStandardError s12.err -PassThru -WindowStyle Hidden
$s13 = Start-Process python -ArgumentList 'srv.py','8813','root.pem','13' -RedirectStandardOutput s13.log -RedirectStandardError s13.err -PassThru -WindowStyle Hidden
Start-Sleep 3
function T { param($port, $cert, $key, $pw, $imp, $cred) "=== $port $cert $key $pw $imp $cred"; & .\st.exe $port $cert $key $pw $imp $cred 2>&1 | Out-String }
foreach ($p in 8812, 8813) {
  T $p client-ec.pem client-ec.key - ncrypt modern
  T $p client-ec.pem client-ec.key - keyctx modern
  T $p client-rsa.pem client-rsa.key - ncrypt modern
  T $p client-ec.pfx - secret pfx modern
  T $p client-int-chain.pem client-int.key - ncrypt modern
}
T 8812 client-ec.pem client-ec.key - ncrypt legacy
T 8812 client-rsa.pem client-rsa.key - ncrypt legacy
T 8813 client-ec.pem client-ec-enc.key secret ncrypt modern
T 8813 client-rsa.pem client-rsa-enc.key secret ncrypt modern
T 8813 client-ec.pem client-ec-3des.key secret ncrypt modern
T 8813 client-rsa.pem client-rsa-3des.key secret ncrypt modern
T 8813 client-ec.pem client-ec-enc.key wrong ncrypt modern
T 8813 client-ec.pem client-ec-enc.key - ncrypt modern
T 8813 client-ec.pem client-ec-trad.key - ncrypt modern
T 8813 client-rsa.pem client-rsa-trad.key - ncrypt modern
T 8813 client-ec.pem client-rsa.key - ncrypt modern
"--- new key files:"; @(Keys) | Where-Object { $before -notcontains $_ }
"--- with the intermediate in the CA store of the user"
certutil -user -addstore CA inter.pem | Select-Object -Last 1
T 8812 client-int-chain.pem client-int.key - ncrypt modern
T 8813 client-int-chain.pem client-int.key - ncrypt modern
"--- 1.2 server"; Get-Content s12.log, s12.err
"--- 1.3 server"; Get-Content s13.log, s13.err
Stop-Process -Id $s12.Id, $s13.Id
exit 0
