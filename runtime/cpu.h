#pragma once
#include <cstdint>
#include <cstring>
struct Cpu { uint32_t eax,ecx,edx,ebx,esp,ebp,esi,edi; bool zf,sf,cf,of; };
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
