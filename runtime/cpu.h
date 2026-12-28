#pragma once
#include <cstdint>
#include <cstring>
struct Cpu { uint32_t eax,ecx,edx,ebx,esp,ebp,esi,edi; bool zf,sf,cf,of; uint32_t fs; };
extern uint8_t* g_mem;   // host pointer to guest address 0
template<class T> static inline T rd(uint32_t a){T v;std::memcpy(&v,g_mem+a,sizeof v);return v;}
template<class T> static inline void wr(uint32_t a,T v){std::memcpy(g_mem+a,&v,sizeof v);}
static inline uint32_t rd8(uint32_t a){return rd<uint8_t>(a);}
static inline uint32_t rd16(uint32_t a){return rd<uint16_t>(a);}
static inline uint32_t rd32(uint32_t a){return rd<uint32_t>(a);}
static inline void wr8(uint32_t a,uint32_t v){wr<uint8_t>(a,(uint8_t)v);}
static inline void wr16(uint32_t a,uint32_t v){wr<uint16_t>(a,(uint16_t)v);}
static inline void wr32(uint32_t a,uint32_t v){wr<uint32_t>(a,v);}
template<int N> static inline uint32_t mask(){return N==32?0xffffffffu:((1u<<(N&31))-1);}
template<int N> static inline uint32_t logic(Cpu&c,uint32_t r){r&=mask<N>();c.zf=!r;c.sf=(r>>(N-1))&1;c.cf=c.of=false;return r;}
template<int N> static inline uint32_t add(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint32_t r=(a+b)&m;
  c.zf=!r;c.sf=(r>>(N-1))&1;c.cf=r<a;c.of=((~(a^b)&(a^r))>>(N-1))&1;return r;}
template<int N> static inline uint32_t sub(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint32_t r=(a-b)&m;
  c.zf=!r;c.sf=(r>>(N-1))&1;c.cf=a<b;c.of=(((a^b)&(a^r))>>(N-1))&1;return r;}

struct Trap { uint32_t target; };
[[noreturn]] static inline void trap(Cpu&,uint32_t t){throw Trap{t};}
void dispatch(Cpu&,uint32_t);
template<int N> static inline void zs(Cpu&c,uint32_t r){c.zf=!r;c.sf=(r>>(N-1))&1;}
template<int N> static inline uint32_t shl_(Cpu&c,uint32_t a,uint32_t n){a&=mask<N>();n&=31;if(!n)return a;
  uint32_t r=(uint32_t)((uint64_t)a<<n)&mask<N>();zs<N>(c,r);c.cf=n<=N&&((a>>(N-n))&1);c.of=((r>>(N-1))&1)^c.cf;return r;}
template<int N> static inline uint32_t shr_(Cpu&c,uint32_t a,uint32_t n){a&=mask<N>();n&=31;if(!n)return a;
  uint32_t r=a>>n;zs<N>(c,r);c.cf=(a>>(n-1))&1;c.of=(a>>(N-1))&1;return r;}
template<int N> static inline uint32_t sar_(Cpu&c,uint32_t a,uint32_t n){a&=mask<N>();n&=31;if(!n)return a;
  int64_t v=a;if((a>>(N-1))&1)v-=(int64_t)1<<N;uint32_t r=(uint32_t)(v>>n)&mask<N>();zs<N>(c,r);c.cf=(v>>(n-1))&1;c.of=false;return r;}
template<int N> static inline uint32_t adc_(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint64_t w=(uint64_t)a+b+c.cf;uint32_t r=(uint32_t)w&m;
  c.of=((~(a^b)&(a^r))>>(N-1))&1;c.cf=w>m;zs<N>(c,r);return r;}
template<int N> static inline uint32_t sbb_(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint32_t k=c.cf,r=(a-b-k)&m;
  c.of=(((a^b)&(a^r))>>(N-1))&1;c.cf=(uint64_t)a<(uint64_t)b+k;zs<N>(c,r);return r;}
static inline int64_t sx(uint32_t v,int n){return n==32?(int64_t)(int32_t)v:(int64_t)(int16_t)v;}
template<int N> static inline uint32_t imul_(Cpu&c,uint32_t a,uint32_t b){int64_t w=sx(a,N)*sx(b,N);uint32_t r=(uint32_t)w&mask<N>();
  c.cf=c.of=w!=sx(r,N);return r;}
static inline void mul32(Cpu&c,uint32_t v){uint64_t w=(uint64_t)c.eax*v;c.eax=(uint32_t)w;c.edx=(uint32_t)(w>>32);c.cf=c.of=c.edx!=0;}
static inline void imul32(Cpu&c,uint32_t v){int64_t w=(int64_t)(int32_t)c.eax*(int32_t)v;c.eax=(uint32_t)w;c.edx=(uint32_t)((uint64_t)w>>32);
  c.cf=c.of=w!=(int64_t)(int32_t)c.eax;}
static inline void div32(Cpu&c,uint32_t v){uint64_t n=((uint64_t)c.edx<<32)|c.eax;if(!v||n/v>0xffffffffu)trap(c,1);
  c.eax=(uint32_t)(n/v);c.edx=(uint32_t)(n%v);}
static inline void idiv32(Cpu&c,uint32_t v){int64_t n=(int64_t)(((uint64_t)c.edx<<32)|c.eax),d=(int32_t)v;
  if(!d||(d==-1&&n==INT64_MIN))trap(c,1);int64_t q=n/d;if(q>INT32_MAX||q<INT32_MIN)trap(c,1);c.eax=(uint32_t)q;c.edx=(uint32_t)(n%d);}
