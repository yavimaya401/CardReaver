#pragma once
#include <cstddef>
typedef struct mbedtls_md_info_t {} mbedtls_md_info_t;
enum { MBEDTLS_MD_SHA256=1 };
int simulator_hmac_sha256(const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*);
inline const mbedtls_md_info_t* mbedtls_md_info_from_type(int){static mbedtls_md_info_t i; return &i;}
inline int mbedtls_md_hmac(const mbedtls_md_info_t*,const unsigned char* key,size_t key_len,const unsigned char* msg,size_t msg_len,unsigned char* output){return simulator_hmac_sha256(key,key_len,msg,msg_len,output);}
