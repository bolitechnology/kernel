// SPDX-License-Identifier: MIT OR Apache-2.0
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/sha.h>
#include "params.h"
#include "wots.h"
#include "xmss_commons.h"
#include "hash_address.h"
static void hex(const char*k,const unsigned char*b,unsigned long n){printf("\"%s\":\"",k);for(unsigned long i=0;i<n;i++)printf("%02x",b[i]);printf("\"");}
int main(void){
  uint32_t oid; xmss_str_to_oid(&oid,"XMSS-SHA2_10_256");
  xmss_params p; xmss_parse_oid(&p,oid);
  unsigned char seed[32], pub_seed[32], leaf[32], sig[2144], md[32];
  for(int i=0;i<32;i++){seed[i]=i;pub_seed[i]=100+i;}
  uint32_t ots[8]={0}, lt[8]={0};
  set_type(ots,0); set_type(lt,1); gen_leaf_wots(&p,leaf,seed,pub_seed,lt,ots);

  printf("{"); hex("pub_seed",pub_seed,32); printf(","); hex("leaf",leaf,32); printf(",\"sigs\":[");
  for(int i=0;i<2;i++){
    char msg[64]; int ml=snprintf(msg,64,"wots-conformance-message-%d",i);
    SHA256((unsigned char*)msg,ml,md);
    set_type(ots,0); wots_sign(&p,sig,md,seed,pub_seed,ots);
    if(i)printf(",");
    printf("{\"message\":\"%s\",",msg); hex("sig",sig,2144); printf("}");
  }
  printf("]}\n"); return 0; }
