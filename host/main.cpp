// Minimal PC host: loads the user's zanthp.exe and runs the translated code until something is missing.
#include "../runtime/cpu.h"
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <string>
#include <vector>
#include <map>
#include <functional>
#include <sys/mman.h>
uint8_t* g_mem;
static const uint32_t SPACE=0x20000000, STACK_TOP=0x1FF00000, TEB=0x1FF10000, IMPORTS=0xF0000000;
static uint32_t heap_next=0x10000000, last_error=0, tls[1088], tls_next=1;
static std::map<uint32_t,uint32_t> sizes;
static std::vector<std::string> names;

static uint32_t alloc(uint32_t n){uint32_t a=heap_next,step=(n+31)&~15u;
  if(n>0x0E000000||a+step>0x1E000000){return 0;}heap_next+=step;sizes[a]=n;memset(g_mem+a,0,n);return a;}
static uint32_t str(const std::string&s){uint32_t a=alloc(s.size()+2);memcpy(g_mem+a,s.data(),s.size());return a;}
static const char* cstr(uint32_t a){return (const char*)g_mem+a;}

struct Api{int args;std::function<uint32_t(uint32_t*)> fn;};
static std::map<std::string,Api> api;
static void def(const char*n,int args,std::function<uint32_t(uint32_t*)> f){api[n]={args,f};}
static void define(){
  static uint32_t cmd,env,exe;
  cmd=str("zanthp.exe");env=alloc(4);exe=str("C:\\ZanZarah\\System\\zanthp.exe");
  def("GetVersion",0,[](uint32_t*){return 0x0A280105u;});
  def("GetVersionExA",1,[](uint32_t*a){wr32(a[0]+4,5);wr32(a[0]+8,1);wr32(a[0]+12,2600);wr32(a[0]+16,2);return 1u;});
  def("GetCommandLineA",0,[](uint32_t*){return cmd;});
  def("GetEnvironmentStrings",0,[](uint32_t*){return env;});
  def("GetEnvironmentStringsW",0,[](uint32_t*){return env;});
  def("FreeEnvironmentStringsA",1,[](uint32_t*){return 1u;});
  def("FreeEnvironmentStringsW",1,[](uint32_t*){return 1u;});
  def("HeapCreate",3,[](uint32_t*){return 0x1000u;});
  def("GetProcessHeap",0,[](uint32_t*){return 0x1000u;});
  def("HeapAlloc",3,[](uint32_t*a){return alloc(a[2]);});
  def("HeapFree",3,[](uint32_t*){return 1u;});          // bump allocator: nothing is reused yet
  def("HeapSize",3,[](uint32_t*a){return sizes[a[2]];});
  def("HeapReAlloc",4,[](uint32_t*a){uint32_t p=alloc(a[3]),o=sizes[a[2]];if(p)memcpy(g_mem+p,g_mem+a[2],o<a[3]?o:a[3]);return p;});
  def("VirtualAlloc",4,[](uint32_t*a){return a[0]?a[0]:alloc(a[1]);});
  def("VirtualFree",3,[](uint32_t*){return 1u;});
  def("GetStartupInfoA",1,[](uint32_t*a){memset(g_mem+a[0],0,68);wr32(a[0],68);return 0u;});
  def("GetStdHandle",1,[](uint32_t*a){return a[0];});
  def("GetFileType",1,[](uint32_t*){return 2u;});
  def("SetHandleCount",1,[](uint32_t*a){return a[0];});
  def("GetACP",0,[](uint32_t*){return 1252u;});
  def("GetOEMCP",0,[](uint32_t*){return 850u;});
  def("GetCPInfo",2,[](uint32_t*a){memset(g_mem+a[1],0,20);wr32(a[1],1);wr8(a[1]+4,'?');return 1u;});
  def("GetLastError",0,[](uint32_t*){return last_error;});
  def("SetLastError",1,[](uint32_t*a){last_error=a[0];return 0u;});
  def("TlsAlloc",0,[](uint32_t*){return tls_next<1088?tls_next++:0xffffffffu;});
  def("TlsSetValue",2,[](uint32_t*a){if(a[0]<1088)tls[a[0]]=a[1];return 1u;});
  def("TlsGetValue",1,[](uint32_t*a){return a[0]<1088?tls[a[0]]:0u;});
  def("TlsFree",1,[](uint32_t*){return 1u;});
  def("GetCurrentThreadId",0,[](uint32_t*){return 1u;});
  def("GetCurrentProcessId",0,[](uint32_t*){return 2u;});
  def("GetCurrentProcess",0,[](uint32_t*){return 0xffffffffu;});
  // single thread so far, so locks do nothing
  def("InitializeCriticalSection",1,[](uint32_t*){return 0u;});
  def("DeleteCriticalSection",1,[](uint32_t*){return 0u;});
  def("EnterCriticalSection",1,[](uint32_t*){return 0u;});
  def("LeaveCriticalSection",1,[](uint32_t*){return 0u;});
  def("InterlockedIncrement",1,[](uint32_t*a){uint32_t v=rd32(a[0])+1;wr32(a[0],v);return v;});
  def("InterlockedDecrement",1,[](uint32_t*a){uint32_t v=rd32(a[0])-1;wr32(a[0],v);return v;});
  def("InterlockedExchange",2,[](uint32_t*a){uint32_t v=rd32(a[0]);wr32(a[0],a[1]);return v;});
  def("GetModuleHandleA",1,[](uint32_t*a){return a[0]?0u:0x400000u;});
  def("GetModuleFileNameA",3,[](uint32_t*a){uint32_t n=strlen(cstr(exe));if(n>=a[2])n=a[2]?a[2]-1:0;memcpy(g_mem+a[1],g_mem+exe,n);wr8(a[1]+n,0);return n;});
  def("SetUnhandledExceptionFilter",1,[](uint32_t*){return 0u;});
  // text conversion: single-byte only (ASCII / Latin-1) for now
  def("WideCharToMultiByte",8,[](uint32_t*a){int n=(int)a[3];if(n<0){n=0;while(rd16(a[2]+2*n))n++;n++;}
    if(!a[5])return (uint32_t)n;if((uint32_t)n>a[5])return 0u;for(int i=0;i<n;i++)wr8(a[4]+i,rd16(a[2]+2*i));return (uint32_t)n;});
  def("MultiByteToWideChar",6,[](uint32_t*a){int n=(int)a[3];if(n<0)n=strlen(cstr(a[2]))+1;
    if(!a[5])return (uint32_t)n;if((uint32_t)n>a[5])return 0u;for(int i=0;i<n;i++)wr16(a[4]+2*i,rd8(a[2]+i));return (uint32_t)n;});
  def("GetStringTypeW",4,[](uint32_t*a){int n=(int)a[2];if(n<0){n=0;while(rd16(a[1]+2*n))n++;n++;}
    for(int i=0;i<n;i++){uint32_t ch=rd16(a[1]+2*i),t=0;if(ch<128){if(isupper(ch))t|=1|256;if(islower(ch))t|=2|256;
      if(isdigit(ch))t|=4;if(isspace(ch))t|=8;if(ispunct(ch))t|=16;if(iscntrl(ch))t|=32;if(isxdigit(ch))t|=128;}wr16(a[3]+2*i,t);}return 1u;});
  def("LCMapStringW",6,[](uint32_t*a){int n=(int)a[3];if(n<0){n=0;while(rd16(a[2]+2*n))n++;n++;}
    if(!a[5])return (uint32_t)n;if((uint32_t)n>a[5])return 0u;for(int i=0;i<n;i++){uint32_t ch=rd16(a[2]+2*i);
      if(ch<128){if(a[1]&0x100)ch=tolower(ch);if(a[1]&0x200)ch=toupper(ch);}wr16(a[4]+2*i,ch);}return (uint32_t)n;});
  // libraries are not loaded: hand out a fake handle and resolve names to our own handlers
  def("LoadLibraryA",1,[](uint32_t*a){printf("    LoadLibraryA(%.200s)\n",cstr(a[0]));return 0x3000u;});
  def("FreeLibrary",1,[](uint32_t*){return 1u;});
  def("GetProcAddress",2,[](uint32_t*a){if(a[1]<0x10000)return 0u;std::string n=cstr(a[1]);printf("    GetProcAddress(%s)\n",n.c_str());
    if(!api.count(n))return 0u;names.push_back(n);return (uint32_t)(IMPORTS+4*(names.size()-1));});
  def("OutputDebugStringA",1,[](uint32_t*a){printf("    debug: %.300s\n",cstr(a[0]));return 0u;});
  def("CreateFileA",7,[](uint32_t*a){printf("    CreateFileA(%.260s) -> not found\n",cstr(a[0]));last_error=2;return 0xffffffffu;});
  def("CreateMutexA",3,[](uint32_t*){last_error=0;return 0x2000u;});
}

void external(Cpu&c,uint32_t t){
  uint32_t k=(t-IMPORTS)/4;
  if(t<IMPORTS||k>=names.size()){printf("STOP: indirect call to unknown address %08x\n",t);exit(2);}
  auto it=api.find(names[k]);
  if(it==api.end()){printf("STOP: import not implemented: %s (called from %08x)\n",names[k].c_str(),rd32(c.esp));exit(3);}
  uint32_t a[12];for(int i=0;i<it->second.args;i++)a[i]=rd32(c.esp+4+4*i);
  printf("  api %s\n",names[k].c_str());
  c.eax=it->second.fn(a);c.esp+=4+4*it->second.args;
}

int main(int argc,char**argv){
  if(argc<2){puts("usage: host zanthp.exe");return 1;}
  FILE*f=fopen(argv[1],"rb");if(!f){perror("open");return 1;}
  std::vector<uint8_t> file;for(int ch;(ch=fgetc(f))!=EOF;)file.push_back(ch);fclose(f);
  g_mem=(uint8_t*)mmap(nullptr,SPACE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
  if(g_mem==MAP_FAILED){perror("mmap");return 1;}
  auto u16=[&](size_t o){return (uint32_t)(file.at(o)|file.at(o+1)<<8);};
  auto u32=[&](size_t o){return u16(o)|u16(o+2)<<16;};
  size_t pe=u32(0x3c),opt=pe+24;uint32_t base=u32(opt+28),entry=base+u32(opt+16);
  size_t sec=opt+u16(pe+20);
  for(uint32_t i=0;i<u16(pe+6);i++,sec+=40){uint32_t va=base+u32(sec+12),n=u32(sec+16),raw=u32(sec+20);
    if((uint64_t)raw+n>file.size()||(uint64_t)va+n>0x10000000){puts("bad section");return 1;}
    memcpy(g_mem+va,file.data()+raw,n);}
  for(uint32_t d=base+u32(opt+104);rd32(d+12);d+=20){
    uint32_t look=base+(rd32(d)?rd32(d):rd32(d+16)),iat=base+rd32(d+16);
    for(;rd32(look);look+=4,iat+=4){uint32_t v=rd32(look);
      std::string n=(v&0x80000000u)?std::string(cstr(base+rd32(d+12)))+" ord"+std::to_string(v&0xffff):std::string(cstr(base+v+2));
      wr32(iat,IMPORTS+4*names.size());names.push_back(n);}}
  define();
  Cpu c={};c.esp=STACK_TOP-16;c.fs=TEB;
  wr32(TEB,0xffffffffu);wr32(TEB+4,STACK_TOP);wr32(TEB+8,STACK_TOP-0x100000);wr32(TEB+0x18,TEB);
  wr32(c.esp,0xdeadbeefu);
  printf("start at %08x\n",entry);
  try{dispatch(c,entry);}catch(Trap&t){printf("STOP: trap at %08x (untranslated function or bad target)\n",t.target);return 4;}
  puts("returned from entry point");return 0;
}
