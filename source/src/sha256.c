#include "sf_core.h"

typedef struct {
    DWORD h[8];
    unsigned long long bits;
    BYTE block[64];
    DWORD used;
} Sha256Ctx;

static DWORD rotr(DWORD x, DWORD n) { return (x >> n) | (x << (32 - n)); }
static DWORD be32(const BYTE *p) { return ((DWORD)p[0]<<24)|((DWORD)p[1]<<16)|((DWORD)p[2]<<8)|p[3]; }
static void putbe32(BYTE *p, DWORD v) { p[0]=(BYTE)(v>>24); p[1]=(BYTE)(v>>16); p[2]=(BYTE)(v>>8); p[3]=(BYTE)v; }

static const DWORD K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static void transform(Sha256Ctx *c, const BYTE *b) {
    DWORD w[64], a,bv,cc,d,e,f,g,h,t1,t2,i;
    for(i=0;i<16;i++) w[i]=be32(b+4*i);
    for(i=16;i<64;i++) {
        DWORD s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
        DWORD s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=c->h[0]; bv=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for(i=0;i<64;i++) {
        DWORD S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
        DWORD ch=(e&f)^((~e)&g);
        t1=h+S1+ch+K[i]+w[i];
        DWORD S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
        DWORD maj=(a&bv)^(a&cc)^(bv&cc);
        t2=S0+maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=bv; bv=a; a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=bv;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}

static void init(Sha256Ctx *c) {
    static const DWORD iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h,iv,sizeof(iv)); c->bits=0; c->used=0;
}
static void update(Sha256Ctx *c,const BYTE *p,DWORD n){
    DWORD take;
    c->bits += ((unsigned long long)n)*8;
    while(n){ take=64-c->used; if(take>n) take=n; memcpy(c->block+c->used,p,take); c->used+=take; p+=take; n-=take; if(c->used==64){transform(c,c->block);c->used=0;} }
}
static void final(Sha256Ctx *c,BYTE out[32]){
    DWORD i;
    c->block[c->used++]=0x80;
    if(c->used>56){while(c->used<64)c->block[c->used++]=0;transform(c,c->block);c->used=0;}
    while(c->used<56)c->block[c->used++]=0;
    for(i=0;i<8;i++) c->block[63-i]=(BYTE)(c->bits>>(8*i));
    transform(c,c->block);
    for(i=0;i<8;i++)putbe32(out+4*i,c->h[i]);
}
void sha256_bytes(const BYTE *data,DWORD len,BYTE out[32]){Sha256Ctx c;init(&c);update(&c,data,len);final(&c,out);}
void sha256_hex(const BYTE hash[32],char out[65]){static const char h[]="0123456789abcdef";DWORD i;for(i=0;i<32;i++){out[i*2]=h[hash[i]>>4];out[i*2+1]=h[hash[i]&15];}out[64]=0;}
