// SPDX-License-Identifier: MIT OR Apache-2.0
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "xmss.h"
static void hex(const char*k,const unsigned char*b,unsigned long n){printf("\"%s\":\"",k);for(unsigned long i=0;i<n;i++)printf("%02x",b[i]);printf("\"");}
int main(void){
  uint32_t oid; xmss_str_to_oid(&oid,"XMSS-SHA2_10_256");
  xmss_params p; xmss_parse_oid(&p,oid);
  unsigned char pk[200], sk[2000]; xmss_keypair(pk,sk,oid);
  printf("{\"oid\":%u,",oid); hex("pk",pk,XMSS_OID_LEN+p.pk_bytes); printf(",\"sigs\":[");
  for(int i=0;i<3;i++){
    char msg[64]; int ml=snprintf(msg,64,"pq-conformance-message-%d",i);
    unsigned char sm[3000]; unsigned long long smlen;
    xmss_sign(sk,sm,&smlen,(unsigned char*)msg,ml);
    if(i)printf(",");
    printf("{\"message\":\"%s\",",msg); hex("sig",sm,smlen-ml); printf("}");
  }
  printf("]}\n"); return 0; }
