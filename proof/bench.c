#include <ares.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static unsigned char *d[400]; static size_t l[400]; static int n;
static double now(void){struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t); return t.tv_sec+t.tv_nsec/1e9;}
int main(int c,char **v){ int i,r; double best=1e9; size_t ok=0;
 for(i=1;i<c&&n<400;i++){FILE *f=fopen(v[i],"rb"); d[n]=malloc(70000); l[n]=fread(d[n],1,70000,f); fclose(f); n++;}
 for(r=0;r<30;r++){ double t=now(); int k; ok=0;
  for(k=0;k<200;k++) for(i=0;i<n;i++){ ares_dns_record_t *rec=NULL; unsigned char *o=NULL; size_t ol;
    if(ares_dns_parse(d[i],l[i],0,&rec)==ARES_SUCCESS){ ok++; if(ares_dns_write(rec,&o,&ol)==ARES_SUCCESS) ares_free_string(o);} ares_dns_record_destroy(rec);}
  t=now()-t; if(t<best) best=t; }
 printf("files %d ok %zu best %.4f s\n",n,ok/200,best); return 0; }
