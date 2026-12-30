#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <utility>
struct Cpu { uint32_t eax,ecx,edx,ebx,esp,ebp,esi,edi; bool zf,sf,cf,of; uint32_t fs; bool pf; double st[8]; uint32_t top, sw=0, cw=0x27f; bool df=false; };
extern uint8_t* g_mem;   // host pointer to guest address 0
template<class T> static inline T rd(uint32_t a){T v;std::memcpy(&v,g_mem+a,sizeof v);return v;}
template<class T> static inline void wr(uint32_t a,T v){std::memcpy(g_mem+a,&v,sizeof v);}
static inline uint32_t rd8(uint32_t a){return rd<uint8_t>(a);}
static inline uint32_t rd16(uint32_t a){return rd<uint16_t>(a);}
static inline uint32_t rd32(uint32_t a){return rd<uint32_t>(a);}
static inline void wr8(uint32_t a,uint32_t v){wr<uint8_t>(a,(uint8_t)v);}
static inline void wr16(uint32_t a,uint32_t v){wr<uint16_t>(a,(uint16_t)v);}
extern uint32_t g_watch,g_watch_len;   // debug: report writes into this guest range
void watch_hit(uint32_t a,uint32_t v);
static inline void wr32(uint32_t a,uint32_t v){if(__builtin_expect(a-g_watch<g_watch_len,0))watch_hit(a,v);wr<uint32_t>(a,v);}
template<int N> static inline uint32_t mask(){return N==32?0xffffffffu:((1u<<(N&31))-1);}
static inline bool par(uint32_t r){return !__builtin_parity(r&0xff);}
template<int N> static inline uint32_t logic(Cpu&c,uint32_t r){r&=mask<N>();c.zf=!r;c.sf=(r>>(N-1))&1;c.pf=par(r);c.cf=c.of=false;return r;}
template<int N> static inline uint32_t add(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint32_t r=(a+b)&m;
  c.zf=!r;c.sf=(r>>(N-1))&1;c.pf=par(r);c.cf=r<a;c.of=((~(a^b)&(a^r))>>(N-1))&1;return r;}
template<int N> static inline uint32_t sub(Cpu&c,uint32_t a,uint32_t b){uint32_t m=mask<N>();a&=m;b&=m;uint32_t r=(a-b)&m;
  c.zf=!r;c.sf=(r>>(N-1))&1;c.pf=par(r);c.cf=a<b;c.of=(((a^b)&(a^r))>>(N-1))&1;return r;}

struct Trap { uint32_t target; };
[[noreturn]] static inline void trap(Cpu&,uint32_t t){throw Trap{t};}
void dispatch(Cpu&,uint32_t);
void external(Cpu&,uint32_t);   // call to an address outside the translated code (imports)
template<int N> static inline void zs(Cpu&c,uint32_t r){c.zf=!r;c.sf=(r>>(N-1))&1;c.pf=par(r);}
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
// rotate through carry: one bit at a time; OF is defined only for a count of 1
template<int N> static inline uint32_t rcl_(Cpu&c,uint32_t a,uint32_t n){a&=mask<N>();n=(n&31)%(N+1);if(!n)return a;
  for(uint32_t i=0;i<n;i++){bool out=(a>>(N-1))&1;a=((a<<1)|c.cf)&mask<N>();c.cf=out;}c.of=((a>>(N-1))&1)^c.cf;return a;}
template<int N> static inline uint32_t rcr_(Cpu&c,uint32_t a,uint32_t n){a&=mask<N>();n=(n&31)%(N+1);if(!n)return a;
  c.of=((a>>(N-1))&1)^c.cf;for(uint32_t i=0;i<n;i++){bool out=a&1;a=(a>>1)|((uint32_t)c.cf<<(N-1));c.cf=out;}return a;}
// double-register shifts (32-bit); OF is defined only for a count of 1
static inline uint32_t shld32(Cpu&c,uint32_t d,uint32_t src,uint32_t n){n&=31;if(!n)return d;uint32_t r=(d<<n)|(src>>(32-n));
  c.cf=(d>>(32-n))&1;c.of=((r^d)>>31)&1;zs<32>(c,r);return r;}
static inline uint32_t shrd32(Cpu&c,uint32_t d,uint32_t src,uint32_t n){n&=31;if(!n)return d;uint32_t r=(d>>n)|(src<<(32-n));
  c.cf=(d>>(n-1))&1;c.of=((r^d)>>31)&1;zs<32>(c,r);return r;}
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

// x87: registers are kept as double (the hardware has 80 bits)
static inline double& ST(Cpu&c,int i){return c.st[(c.top+i)&7];}
static inline void fpush(Cpu&c,double v){c.top=(c.top-1)&7;c.st[c.top]=v;}
static inline void fpop(Cpu&c){c.top=(c.top+1)&7;}
static inline double pc(Cpu&c,double v){return (c.cw&0x300)?v:(double)(float)v;}
static inline double ldf32(uint32_t a){return rd<float>(a);}
static inline double ldf64(uint32_t a){return rd<double>(a);}
static inline void stf32(uint32_t a,double v){wr<float>(a,(float)v);}
static inline void stf64(uint32_t a,double v){wr<double>(a,v);}
static inline double fround(Cpu&c,double v){switch((c.cw>>10)&3){case 1:return std::floor(v);case 2:return std::ceil(v);
  case 3:return std::trunc(v);default:return std::nearbyint(v);}}
static inline int64_t fist(Cpu&c,int bits){double r=fround(c,ST(c,0)),lim=std::ldexp(1.0,bits-1);
  if(!(r>=-lim&&r<lim)) return bits==64?INT64_MIN:-((int64_t)1<<(bits-1));return (int64_t)r;}
static inline void fcom_(Cpu&c,double a,double b){uint32_t f=(a!=a||b!=b)?0x4500:a<b?0x100:a==b?0x4000:0;c.sw=(c.sw&~0x4700)|f;}
static inline uint32_t fsw(Cpu&c){return (c.sw&~0x3800u)|(c.top<<11);}

// fnsave/frstor: 28-byte environment, then ST0..ST7 as 80-bit values
static inline void st80(uint32_t a,double v){uint64_t b;std::memcpy(&b,&v,8);uint16_t se=(b>>63)<<15;int e=(b>>52)&0x7ff;uint64_t m=b&0xfffffffffffffULL;
  if(e==0x7ff){se|=0x7fff;m=(1ULL<<63)|(m<<11);}else if(e){se|=e-1023+16383;m=(1ULL<<63)|(m<<11);}
  else if(m){int z=__builtin_clzll(m);se|=16383-1022-(z-11);m<<=z;}
  wr<uint64_t>(a,m);wr<uint16_t>(a+8,se);}
static inline double ld80(uint32_t a){uint64_t m=rd<uint64_t>(a);uint16_t se=rd<uint16_t>(a+8);int e=se&0x7fff;double v;
  if(e==0x7fff)v=(m<<1)?NAN:INFINITY;else v=std::ldexp((double)m,(e?e:1)-16383-63);return (se&0x8000)?-v:v;}
static inline void fsave_(Cpu&c,uint32_t a){std::memset(g_mem+a,0,108);wr16(a,c.cw);wr16(a+4,fsw(c));wr16(a+8,0);
  for(int i=0;i<8;i++)st80(a+28+10*i,ST(c,i));c.cw=0x37f;c.sw=0;c.top=0;}
static inline void frstor_(Cpu&c,uint32_t a){c.cw=rd16(a);uint32_t w=rd16(a+4);c.sw=w;c.top=(w>>11)&7;
  for(int i=0;i<8;i++)ST(c,i)=ld80(a+28+10*i);}
