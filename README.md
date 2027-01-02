Checks how Schannel behaves with a client certificate whose private key is only
in memory, and with a key that is stored for a moment. For
https://github.com/c-ares/c-ares/pull/1776

The server is OpenSSL (Python). `st.c` is the client, `mk.sh` makes the test
certificates, and `run.ps1` prints one line for each case.
