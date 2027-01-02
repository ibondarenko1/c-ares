/* st.exe port cert.pem|file.pfx key.pem password|- import(ncrypt|keyctx|pfx|capi|named) cred(modern|legacy) */
#define WIN32_LEAN_AND_MEAN
#define SCHANNEL_USE_BLACKLISTS
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char *slurp(const char *p, DWORD *n){ FILE *f=fopen(p,"rb"); char *b; if(!f){printf("no %s\n",p);exit(1);} b=malloc(100000); *n=(DWORD)fread(b,1,99999,f); b[*n]=0; fclose(f); return b; }
static BYTE *pem(const char *t,DWORD *n){ BYTE *d=malloc(20000); *n=20000; if(!CryptStringToBinaryA(t,0,CRYPT_STRING_BASE64HEADER,d,n,NULL,NULL)){printf("pem %08lx\n",GetLastError());exit(1);} return d; }
int main(int c,char **v){
 WSADATA w; SOCKET s; struct sockaddr_in a; DWORD n,dn; char *t; BYTE *d; PCCERT_CONTEXT cert; NCRYPT_PROV_HANDLE prov; NCRYPT_KEY_HANDLE key=0; SECURITY_STATUS ss; WCHAR pw[100]; NCryptBuffer b; NCryptBufferDesc bd; HCERTSTORE st;
 CredHandle anon,cli; CtxtHandle ctx; TimeStamp ts; static char in[200000]; int inlen=0,have=0,usecli=0,round=0; const char *next;
 (void)c; WSAStartup(0x202,&w);
 if(!strcmp(v[5],"pfx")){ CRYPT_DATA_BLOB pb; t=slurp(v[2],&n); pb.pbData=(BYTE*)t; pb.cbData=n; MultiByteToWideChar(CP_UTF8,0,v[4],-1,pw,100); st=PFXImportCertStore(&pb,pw,PKCS12_NO_PERSIST_KEY); printf("pfx store %p %08lx\n",(void*)st,st?0:GetLastError()); if(!st) return 1; cert=CertFindCertificateInStore(st,X509_ASN_ENCODING,0,CERT_FIND_HAS_PRIVATE_KEY,NULL,NULL); printf("cert %p\n",(void*)cert); if(!cert) return 1; { CERT_KEY_CONTEXT kc; DWORD l=sizeof kc; memset(&kc,0,sizeof kc); if(CertGetCertificateContextProperty(cert,CERT_KEY_CONTEXT_PROP_ID,&kc,&l)) printf("key spec %08lx\n",kc.dwKeySpec); else printf("no key context %08lx\n",GetLastError()); l=0; printf("key prov info %d\n",CertGetCertificateContextProperty(cert,CERT_KEY_PROV_INFO_PROP_ID,NULL,&l)); } goto acquire; }
 st=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,0,NULL);
 t=slurp(v[2],&n); d=pem(t,&dn);
 if(!CertAddEncodedCertificateToStore(st,X509_ASN_ENCODING,d,dn,CERT_STORE_ADD_ALWAYS,&cert)){printf("cert %08lx\n",GetLastError());return 1;}
 next=strstr(t+10,"-----BEGIN CERT"); if(next){ d=pem(next,&dn); printf("intermediate added %d\n",CertAddEncodedCertificateToStore(st,X509_ASN_ENCODING,d,dn,CERT_STORE_ADD_ALWAYS,NULL)); }
 t=slurp(v[3],&n); d=pem(t,&dn);
 if(!strcmp(v[5],"capi")){ CRYPT_PRIVATE_KEY_INFO *pk; DWORD l=0; BYTE *blob; HCRYPTPROV hp; HCRYPTKEY hk; CERT_KEY_CONTEXT kc;
  if(!CryptDecodeObjectEx(X509_ASN_ENCODING|PKCS_7_ASN_ENCODING,PKCS_PRIVATE_KEY_INFO,d,dn,CRYPT_DECODE_ALLOC_FLAG,NULL,&pk,&l)){printf("pkcs8 %08lx\n",GetLastError());return 1;}
  printf("algorithm %s\n",pk->Algorithm.pszObjId); l=0;
  if(!CryptDecodeObjectEx(X509_ASN_ENCODING|PKCS_7_ASN_ENCODING,PKCS_RSA_PRIVATE_KEY,pk->PrivateKey.pbData,pk->PrivateKey.cbData,CRYPT_DECODE_ALLOC_FLAG,NULL,&blob,&l)){printf("rsa %08lx\n",GetLastError());return 1;}
  if(!CryptAcquireContextA(&hp,NULL,NULL,getenv("PROV")?atoi(getenv("PROV")):PROV_RSA_AES,CRYPT_VERIFYCONTEXT)){printf("context %08lx\n",GetLastError());return 1;}
  if(getenv("SIGN")) ((BLOBHEADER*)blob)->aiKeyAlg=CALG_RSA_SIGN;
  if(!CryptImportKey(hp,blob,l,0,0,&hk)){printf("capi import %08lx\n",GetLastError());return 1;}
  memset(&kc,0,sizeof kc); kc.cbSize=sizeof kc; kc.hCryptProv=hp; kc.dwKeySpec=getenv("SIGN")?AT_SIGNATURE:AT_KEYEXCHANGE; if(!CertSetCertificateContextProperty(cert,CERT_KEY_CONTEXT_PROP_ID,0,&kc)) printf("setprop %08lx\n",GetLastError());
  puts("capi import ok"); goto acquire; }
 ss=NCryptOpenStorageProvider(&prov,MS_KEY_STORAGE_PROVIDER,0); if(ss){printf("prov %08lx\n",ss);return 1;}
 if(strcmp(v[4],"-")){ MultiByteToWideChar(CP_UTF8,0,v[4],-1,pw,100); b.BufferType=NCRYPTBUFFER_PKCS_SECRET; b.pvBuffer=pw; b.cbBuffer=(ULONG)((wcslen(pw)+1)*2); bd.ulVersion=NCRYPTBUFFER_VERSION; bd.cBuffers=1; bd.pBuffers=&b; }
 if(!strcmp(v[5],"named")){ static WCHAR nm[]=L"c-ares probe"; b.BufferType=NCRYPTBUFFER_PKCS_KEY_NAME; b.pvBuffer=nm; b.cbBuffer=sizeof nm; bd.ulVersion=NCRYPTBUFFER_VERSION; bd.cBuffers=1; bd.pBuffers=&b; }
 ss=NCryptImportKey(prov,0,NCRYPT_PKCS8_PRIVATE_KEY_BLOB,strcmp(v[4],"-")||!strcmp(v[5],"named")?&bd:NULL,&key,d,dn,NCRYPT_SILENT_FLAG); printf("import %08lx\n",ss); if(ss) return 1;
 { WCHAR nm[200]=L""; DWORD r=0; SECURITY_STATUS q=NCryptGetProperty(key,NCRYPT_NAME_PROPERTY,(PBYTE)nm,sizeof nm-2,&r,0); DWORD ex=0; SECURITY_STATUS q2=NCryptGetProperty(key,NCRYPT_EXPORT_POLICY_PROPERTY,(PBYTE)&ex,4,&r,0); printf("name %08lx '%ls' export policy %08lx %lu\n",q,nm,q2,ex); }
 if(!strcmp(v[5],"named")){ CRYPT_KEY_PROV_INFO pi; memset(&pi,0,sizeof pi); pi.pwszContainerName=L"c-ares probe"; pi.pwszProvName=MS_KEY_STORAGE_PROVIDER; if(!CertSetCertificateContextProperty(cert,CERT_KEY_PROV_INFO_PROP_ID,0,&pi)) printf("setprop %08lx\n",GetLastError()); }
 else if(!strcmp(v[5],"ncrypt")){ if(!CertSetCertificateContextProperty(cert,CERT_NCRYPT_KEY_HANDLE_PROP_ID,0,&key)) printf("setprop %08lx\n",GetLastError()); }
 else { CERT_KEY_CONTEXT kc; memset(&kc,0,sizeof kc); kc.cbSize=sizeof kc; kc.hNCryptKey=key; kc.dwKeySpec=CERT_NCRYPT_KEY_SPEC; if(!CertSetCertificateContextProperty(cert,CERT_KEY_CONTEXT_PROP_ID,0,&kc)) printf("setprop %08lx\n",GetLastError()); }
 { DWORD l=0; CERT_PUBLIC_KEY_INFO *pi; if(CryptExportPublicKeyInfoEx(key,CERT_NCRYPT_KEY_SPEC,X509_ASN_ENCODING,NULL,0,NULL,NULL,&l)&&(pi=malloc(l))!=NULL&&CryptExportPublicKeyInfoEx(key,CERT_NCRYPT_KEY_SPEC,X509_ASN_ENCODING,NULL,0,NULL,pi,&l)) printf("public keys equal %d, bits %lu\n",CertComparePublicKeyInfo(X509_ASN_ENCODING,&cert->pCertInfo->SubjectPublicKeyInfo,pi),CertGetPublicKeyLength(X509_ASN_ENCODING,&cert->pCertInfo->SubjectPublicKeyInfo)); else printf("export public %08lx\n",GetLastError()); }
acquire:
 { int i; for(i=0;i<2;i++){ CredHandle *h=i?&cli:&anon; if(!strcmp(v[6],"modern")){ SCH_CREDENTIALS cr; memset(&cr,0,sizeof cr); cr.dwVersion=SCH_CREDENTIALS_VERSION; { static TLS_PARAMETERS tp; memset(&tp,0,sizeof tp); tp.grbitDisabledProtocols=(DWORD)~SP_PROT_TLS1_2_CLIENT; if(getenv("NO13")){ cr.cTlsParameters=1; cr.pTlsParameters=&tp; } } cr.dwFlags=SCH_CRED_MANUAL_CRED_VALIDATION|SCH_CRED_NO_DEFAULT_CREDS|SCH_USE_STRONG_CRYPTO; if(i){cr.cCreds=1;cr.paCred=&cert;} ss=AcquireCredentialsHandleA(NULL,(char*)UNISP_NAME_A,SECPKG_CRED_OUTBOUND,NULL,&cr,NULL,NULL,h,&ts); }
   else { SCHANNEL_CRED cr; memset(&cr,0,sizeof cr); cr.dwVersion=SCHANNEL_CRED_VERSION; cr.dwFlags=SCH_CRED_MANUAL_CRED_VALIDATION|SCH_CRED_NO_DEFAULT_CREDS|SCH_USE_STRONG_CRYPTO; cr.grbitEnabledProtocols=SP_PROT_TLS1_2_CLIENT; if(i){cr.cCreds=1;cr.paCred=&cert;} ss=AcquireCredentialsHandleA(NULL,(char*)UNISP_NAME_A,SECPKG_CRED_OUTBOUND,NULL,&cr,NULL,NULL,h,&ts); }
   printf("acquire %s %08lx\n",i?"client":"anonymous",ss); if(ss) return 2; } }
 if(!strcmp(v[5],"named")&&!getenv("KEEP")){ printf("delete %08lx\n",NCryptDeleteKey(key,0)); key=0; }
 again: s=socket(AF_INET,SOCK_STREAM,0); memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_port=htons((u_short)(round?8812+8813-atoi(v[1]):atoi(v[1]))); a.sin_addr.s_addr=htonl(INADDR_LOOPBACK); if(connect(s,(struct sockaddr*)&a,sizeof a)){printf("connect %d\n",WSAGetLastError());return 1;}
 { int reinvoke=0; for(;;){ SecBuffer ib[2],ob[2]; SecBufferDesc id={SECBUFFER_VERSION,2,ib},od={SECBUFFER_VERSION,2,ob}; ULONG fl=0; int i;
   if(have && !reinvoke){ int r=recv(s,in+inlen,sizeof in-inlen,0); if(r<=0){printf("recv %d %d\n",r,WSAGetLastError());return 3;} inlen+=r; }
   reinvoke=0;
   ib[0].BufferType=SECBUFFER_TOKEN; ib[0].pvBuffer=in; ib[0].cbBuffer=inlen; ib[1].BufferType=SECBUFFER_EMPTY; ib[1].pvBuffer=NULL; ib[1].cbBuffer=0;
   memset(ob,0,sizeof ob); ob[0].BufferType=SECBUFFER_TOKEN; ob[1].BufferType=SECBUFFER_ALERT;
   ss=InitializeSecurityContextA(usecli?&cli:&anon,have?&ctx:NULL,(char*)"dot.test",ISC_REQ_SEQUENCE_DETECT|ISC_REQ_REPLAY_DETECT|ISC_REQ_CONFIDENTIALITY|ISC_REQ_EXTENDED_ERROR|ISC_REQ_ALLOCATE_MEMORY|ISC_REQ_STREAM|ISC_REQ_MANUAL_CRED_VALIDATION|(usecli?ISC_REQ_USE_SUPPLIED_CREDS:0),0,0,have?&id:NULL,0,&ctx,&od,&fl,&ts);
   printf("ISC(%s) in %d -> %08lx out %lu extra %lu\n",usecli?"client":"anon",inlen,ss,ob[0].cbBuffer,ib[1].BufferType==SECBUFFER_EXTRA?ib[1].cbBuffer:0);
   if(ss==SEC_E_OK||ss==SEC_I_CONTINUE_NEEDED||ss==SEC_I_INCOMPLETE_CREDENTIALS) have=1;
   for(i=0;i<2;i++) if(ob[i].cbBuffer&&ob[i].pvBuffer){ send(s,ob[i].pvBuffer,ob[i].cbBuffer,0); FreeContextBuffer(ob[i].pvBuffer); }
   if(ss==SEC_E_INCOMPLETE_MESSAGE) continue;
   if(ss==SEC_I_INCOMPLETE_CREDENTIALS){ PCCERT_CONTEXT rc=NULL; SECURITY_STATUS q; SecPkgContext_ConnectionInfo ci; char nm[200]="";
     q=QueryContextAttributes(&ctx,SECPKG_ATTR_REMOTE_CERT_CONTEXT,&rc); if(!q&&rc) CertGetNameStringA(rc,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,NULL,nm,200); printf("  server asks for a certificate; remote cert %08lx '%s'",q,nm);
     memset(&ci,0,sizeof ci); q=QueryContextAttributes(&ctx,SECPKG_ATTR_CONNECTION_INFO,&ci); printf(" conn info %08lx proto %lx\n",q,ci.dwProtocol);
     { SecPkgContext_IssuerListInfoEx li; memset(&li,0,sizeof li); q=QueryContextAttributes(&ctx,SECPKG_ATTR_ISSUER_LIST_EX,&li); printf("  issuer list %08lx %lu\n",q,li.cIssuers); }
     if(usecli){puts("  again, giving up");return 4;} usecli=1; reinvoke=1; continue; }
   if(ss!=SEC_E_OK&&ss!=SEC_I_CONTINUE_NEEDED) return 5;
   if(ib[1].BufferType==SECBUFFER_EXTRA){ memmove(in,in+inlen-ib[1].cbBuffer,ib[1].cbBuffer); inlen=ib[1].cbBuffer; if(ss==SEC_I_CONTINUE_NEEDED) reinvoke=1; } else inlen=0;
   if(ss==SEC_E_OK) break; } }
 puts("handshake done");
 for(;;){ SecBuffer m[4]; SecBufferDesc md={SECBUFFER_VERSION,4,m}; int i; if(!inlen){ int r=recv(s,in,sizeof in,0); if(r<=0){printf("recv %d\n",r);break;} inlen=r; }
  memset(m,0,sizeof m); m[0].BufferType=SECBUFFER_DATA; m[0].pvBuffer=in; m[0].cbBuffer=inlen; ss=DecryptMessage(&ctx,&md,0,NULL); printf("Decrypt %08lx\n",ss);
  if(ss==SEC_E_OK){ for(i=0;i<4;i++) if(m[i].BufferType==SECBUFFER_DATA) printf("DATA '%.*s'\n",(int)m[i].cbBuffer,(char*)m[i].pvBuffer); break; }
  if(ss==SEC_I_RENEGOTIATE){ for(i=0;i<4;i++) if(m[i].BufferType==SECBUFFER_EXTRA) break; if(i<4){ SecBuffer ib[2],ob[1]; SecBufferDesc id={SECBUFFER_VERSION,2,ib},od={SECBUFFER_VERSION,1,ob}; ULONG fl; memmove(in,m[i].pvBuffer,m[i].cbBuffer); inlen=m[i].cbBuffer; ib[0].BufferType=SECBUFFER_TOKEN; ib[0].pvBuffer=in; ib[0].cbBuffer=inlen; ib[1].BufferType=SECBUFFER_EMPTY; ib[1].pvBuffer=NULL; ib[1].cbBuffer=0; memset(ob,0,sizeof ob); ob[0].BufferType=SECBUFFER_TOKEN;
     ss=InitializeSecurityContextA(usecli?&cli:&anon,&ctx,(char*)"dot.test",ISC_REQ_SEQUENCE_DETECT|ISC_REQ_REPLAY_DETECT|ISC_REQ_CONFIDENTIALITY|ISC_REQ_ALLOCATE_MEMORY|ISC_REQ_STREAM|ISC_REQ_MANUAL_CRED_VALIDATION|ISC_REQ_USE_SUPPLIED_CREDS,0,0,&id,0,NULL,&od,&fl,&ts); printf("post ISC %08lx\n",ss); if(ib[1].BufferType==SECBUFFER_EXTRA){ memmove(in,in+inlen-ib[1].cbBuffer,ib[1].cbBuffer); inlen=ib[1].cbBuffer; } else inlen=0; continue; } }
  break; }
 closesocket(s); if(!round&&getenv("TWICE")){ puts("-- second connection, other server"); round=1; inlen=have=usecli=0; goto again; }
 if(!strcmp(v[5],"named")&&key) printf("delete at the end %08lx\n",NCryptDeleteKey(key,0));
 return 0; }
