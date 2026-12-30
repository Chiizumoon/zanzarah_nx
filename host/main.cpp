// Minimal PC host: loads the user's zanthp.exe and runs the translated code until something is missing.
#include "../runtime/cpu.h"
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <algorithm>
#include <time.h>
#include <signal.h>
#include <execinfo.h>
#include <unistd.h>
#include <strings.h>
#include <cctype>
#include <string>
#include <vector>
#include <map>
#include <functional>
#include <sys/mman.h>
uint8_t* g_mem;
uint32_t g_watch=0xffffffffu,g_watch_len=1;
void watch_hit(uint32_t a,uint32_t v){printf("WATCH [%06x] = %08x by",a,v);void*bt[6];int n=backtrace(bt,6);fflush(stdout);backtrace_symbols_fd(bt+1,n-1,1);}
static const uint32_t SPACE=0x60000000, STACK_TOP=0x5FF00000, TEB=0x5FF10000, IMPORTS=0xF0000000;
static uint32_t heap_next=0x10000000, last_error=0, tls[1088], tls_next=1;
static std::map<uint32_t,uint32_t> sizes;
static std::vector<std::string> names;

// first-fit free list with coalescing; blocks are 16-byte aligned
static std::map<uint32_t,uint32_t> free_blocks,used_blocks;   // address -> rounded size
static uint32_t alloc(uint32_t n){
  if(n>0x20000000){printf("ALLOC FAILED: %u bytes\n",n);return 0;}
  if(n>=(1u<<20)&&getenv("ZZ_FILES"))fprintf(stderr,"ALLOC %u\n",n);
  uint32_t step=(n+31)&~15u,a=0;
  for(auto it=free_blocks.begin();it!=free_blocks.end();++it)if(it->second>=step){
    a=it->first;uint32_t rest=it->second-step;free_blocks.erase(it);if(rest)free_blocks[a+step]=rest;break;}
  if(!a){if((uint64_t)heap_next+step>0x58000000){printf("ALLOC FAILED: %u bytes\n",n);return 0;}a=heap_next;heap_next+=step;}
  used_blocks[a]=step;sizes[a]=n;if(g_watch>=a&&g_watch<a+step)printf("BLOCK alloc %08x size %u\n",a,n);memset(g_mem+a,0,n);return a;
}
static void release(uint32_t a){
  auto u=used_blocks.find(a);if(u==used_blocks.end())return;
  if(g_watch>=a&&g_watch<a+u->second){printf("BLOCK free %08x by\n",a);fflush(stdout);void*bt[14];int k=backtrace(bt,14);backtrace_symbols_fd(bt+1,k-1,1);}
  uint32_t n=u->second;used_blocks.erase(u);sizes.erase(a);
  auto next=free_blocks.lower_bound(a);
  if(next!=free_blocks.end()&&a+n==next->first){n+=next->second;next=free_blocks.erase(next);}
  if(next!=free_blocks.begin()){auto prev=std::prev(next);if(prev->first+prev->second==a){prev->second+=n;return;}}
  free_blocks[a]=n;
}
static uint32_t str(const std::string&s){uint32_t a=alloc(s.size()+2);memcpy(g_mem+a,s.data(),s.size());return a;}
static const char* cstr(uint32_t a){return (const char*)g_mem+a;}

static std::string gamedir=".";
static std::string curdir;
static std::map<uint32_t,FILE*> files;
static uint32_t file_next=0x4000;
// Windows paths ignore letter case: match every component against the directory listing
static std::string resolve(const std::string&p){
  std::string cur=gamedir;
  for(size_t i=0;i<=p.size();){
    size_t j=p.find('/',i);if(j==std::string::npos)j=p.size();
    std::string part=p.substr(i,j-i),found=part;i=j+1;
    if(part.empty()||part==".")continue;
    if(part!="..")if(DIR*d=opendir(cur.c_str())){
      while(dirent*e=readdir(d))if(!strcasecmp(e->d_name,part.c_str())){found=e->d_name;break;}
      closedir(d);}
    cur+="/"+found;
  }
  return cur;
}
struct Api{int args;std::function<uint32_t(uint32_t*)> fn;};
static std::map<std::string,Api> api;
// .rdata (including the import table) is read-only on Windows too: report whoever writes there
static void on_fault(int,siginfo_t*si,void*){
  printf("FAULT at guest %08lx\n",(unsigned long)((uint8_t*)si->si_addr-g_mem));fflush(stdout);
  void*bt[12];int n=backtrace(bt,12);backtrace_symbols_fd(bt,n,1);_exit(7);
}
static Cpu* cur_cpu;
// call a stdcall function inside the game (enumeration callbacks)
static uint32_t guest_call(uint32_t fn,const std::vector<uint32_t>&args){
  Cpu&c=*cur_cpu;Cpu saved=c;
  for(size_t i=args.size();i--;){c.esp-=4;wr32(c.esp,args[i]);}
  c.esp-=4;wr32(c.esp,0xdeadbeefu);dispatch(c,fn);
  uint32_t r=c.eax;c=saved;return r;
}
static void def(const char*n,int args,std::function<uint32_t(uint32_t*)> f){api[n]={args,f};}
// A fake COM object: guest memory holding a vtable whose slots lead back into our handlers.
struct Method{const char*name;int args;};   // args include "this"
static uint32_t com_object(const std::string&iface,const std::vector<Method>&methods){
  uint32_t vt=alloc(4*methods.size()),obj=alloc(4);wr32(obj,vt);
  for(size_t i=0;i<methods.size();i++){
    std::string n=iface+"::"+methods[i].name;
    if(!api.count(n)){std::string copy=n;api[n]={methods[i].args,[copy](uint32_t*){printf("  unimplemented method %s\n",copy.c_str());exit(6);return 0u;}};}
    wr32(vt+4*i,IMPORTS+4*names.size());names.push_back(n);
  }
  return obj;
}
static void ok(const char*n,int args){api[n]={args,[](uint32_t*){return 0u;}};}   // S_OK, no effect

// DirectInput 7 with a keyboard and mouse that never report anything
static void define_dinput(){
  static const std::vector<Method> device={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"GetCapabilities",2},{"EnumObjects",4},
    {"GetProperty",3},{"SetProperty",3},{"Acquire",1},{"Unacquire",1},{"GetDeviceState",3},{"GetDeviceData",5},{"SetDataFormat",2},
    {"SetEventNotification",2},{"SetCooperativeLevel",3},{"GetObjectInfo",4},{"GetDeviceInfo",2},{"RunControlPanel",3},{"Initialize",4},
    {"CreateEffect",5},{"EnumEffects",4},{"GetEffectInfo",3},{"GetForceFeedbackState",2},{"SendForceFeedbackCommand",2},
    {"EnumCreatedEffectObjects",4},{"Escape",2},{"Poll",1},{"SendDeviceData",5}};
  static const std::vector<Method> input={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"CreateDevice",4},{"EnumDevices",5},
    {"GetDeviceStatus",2},{"RunControlPanel",3},{"Initialize",4},{"FindDevice",4},{"CreateDeviceEx",5}};
  def("DirectInputCreateEx",5,[](uint32_t*a){wr32(a[3],com_object("IDirectInput7",input));return 0u;});
  def("IDirectInput7::CreateDevice",4,[](uint32_t*a){wr32(a[2],com_object("IDirectInputDevice7",device));return 0u;});
  def("IDirectInput7::CreateDeviceEx",5,[](uint32_t*a){wr32(a[3],com_object("IDirectInputDevice7",device));return 0u;});
  def("IDirectInput7::EnumDevices",5,[](uint32_t*){return 0u;});   // no joysticks
  ok("IDirectInput7::Release",1);
  ok("IDirectInputDevice7::Release",1);ok("IDirectInputDevice7::Acquire",1);ok("IDirectInputDevice7::Unacquire",1);
  ok("IDirectInputDevice7::SetDataFormat",2);ok("IDirectInputDevice7::SetCooperativeLevel",3);ok("IDirectInputDevice7::SetProperty",3);
  ok("IDirectInputDevice7::SetEventNotification",2);ok("IDirectInputDevice7::Poll",1);
  def("IDirectInputDevice7::GetProperty",3,[](uint32_t*a){if(rd32(a[2])>=20)wr32(a[2]+16,0);return 0u;});
  // DIDEVCAPS: report an attached device with no special features; keep the size set by the caller
  def("IDirectInputDevice7::GetCapabilities",2,[](uint32_t*a){uint32_t n=rd32(a[1]);if(n>=24&&n<=64){memset(g_mem+a[1]+4,0,n-4);wr32(a[1]+4,1);}return 0u;});
  ok("IDirectInputDevice7::EnumObjects",4);   // the device exposes no objects, so the callback is never called
  def("IDirectInputDevice7::GetDeviceState",3,[](uint32_t*a){if(a[1]<=4096)memset(g_mem+a[2],0,a[1]);return 0u;});
  def("IDirectInputDevice7::GetDeviceData",5,[](uint32_t*a){if(a[3])wr32(a[3],0);return 0u;});
}
// HCNetR.dll (multiplayer): every function reports that there is no network. thiscall, callee pops.
static void define_network(){
  static const std::pair<const char*,int> fns[]={
  {"?UnLock@CNetMutex@@QBEXXZ",0},
  {"?GetVersionString@CNetwork@@QAEPADXZ",0},
  {"?TheObject@CNetwork@@SAAAV1@XZ",0},
  {"?Lock@CNetMutex@@QBE_N_N@Z",1},
  {"?Send@CNetMessage@@QAE_NABVCNetFederate@@@Z",1},
  {"?InitiatePing@CNetGame@@QAE_N_N00@Z",3},
  {"?StartGamesListening@CNetwork@@QAE_NAAVIGamesListener@@@Z",1},
  {"?MaintainAsyncGames@CNetwork@@QAE_NXZ",0},
  {"?SetUserDefinedData@CNetGame@@QAEXPAXH@Z",2},
  {"??1INetMessageListener@@UAE@XZ",0},
  {"?CreateChannel@CNetwork@@QAEPAVCNetChannel@@H@Z",1},
  {"?GetFederateFromID@CNetGame@@QAEPAVCNetFederate@@H@Z",1},
  {"?Now@CNetWatch@@SAAAV1@XZ",0},
  {"?RemoveListener@CNetChannel@@QAEXAAVINetMessageListener@@@Z",1},
  {"?AddListener@CNetChannel@@QAEXAAVINetMessageListener@@@Z",1},
  {"?GetUserDefinedData@CNetGame@@QAEXPAXH@Z",2},
  {"?StopGamesListening@CNetwork@@QAE_NXZ",0},
  {"?Join@CNetGame@@QAE_NPAD@Z",1},
  {"?CreateFederate@CNetGame@@QAEPAVCNetFederate@@PADHPAX@Z",3},
  {"?Init@CNetwork@@QAE_NU_GUID@@@Z",4},
  {"?NumberOfServiceproviders@CNetwork@@QAEHXZ",0},
  {"?SetIP@CServiceProvider@@QAEXPBDH@Z",2},
  {"?SelectProvider@CNetwork@@QAE_NH@Z",1},
  {"?SynchronizeMessages@CNetwork@@QAE_NXZ",0},
  {"?Shutdown@CNetwork@@QAEXXZ",0},
  {"??0CNetMessage@@QAE@ABVCNetFederate@@ABVCNetChannel@@HPBX@Z",4},
  {"?ForwardFrom@CNetMessage@@QAE_NABVCNetFederate@@0@Z",2},
  {"??1CNetMessage@@UAE@XZ",0},
  {"?Close@CNetGame@@QAE_NXZ",0},
  {"?CreateGame@CNetwork@@QAEPAVCNetGame@@QADH_N@Z",3},
  {"?Create@CNetGame@@QAE_NXZ",0},
  {"?FindAllPlayers@CNetGame@@QAE_NXZ",0},
  };
  static uint32_t network=alloc(4096),watch=alloc(256),version=str("1.0.4");
  for(auto&f:fns){std::string n=f.first;api[n]={f.second,[](uint32_t*){return 0u;}};}
  api["?TheObject@CNetwork@@SAAAV1@XZ"].fn=[](uint32_t*){return network;};
  api["?Now@CNetWatch@@SAAAV1@XZ"].fn=[](uint32_t*){return watch;};
  api["?GetVersionString@CNetwork@@QAEPADXZ"].fn=[](uint32_t*){return version;};
  api["?Init@CNetwork@@QAE_NU_GUID@@@Z"].fn=[](uint32_t*){return 1u;};
}
static uint32_t device_desc;   // D3DDEVICEDESC7 shared by the enumeration and GetCaps
// Surfaces live in guest memory so that the game can lock and fill them.
struct Surface{uint32_t w,h,bpp,pitch,pixels,caps,back;};
static std::map<uint32_t,Surface> surfaces;
static uint32_t mode_w=640,mode_h=480,mode_bpp=16;
static uint32_t make_surface(uint32_t w,uint32_t h,uint32_t bpp,uint32_t caps);
static void fill_desc(const Surface&s,uint32_t d){   // DDSURFACEDESC2
  memset(g_mem+d,0,124);wr32(d,124);wr32(d+4,0x100f);wr32(d+8,s.h);wr32(d+12,s.w);wr32(d+16,s.pitch);wr32(d+36,s.pixels);
  wr32(d+72,32);wr32(d+76,0x40);wr32(d+84,s.bpp);wr32(d+88,s.bpp==16?0xf800:0xff0000);wr32(d+92,s.bpp==16?0x7e0:0xff00);
  wr32(d+96,s.bpp==16?0x1f:0xff);wr32(d+104,s.caps);
}
static uint32_t make_surface(uint32_t w,uint32_t h,uint32_t bpp,uint32_t caps){
  static const char*n[]={"QueryInterface","AddRef","Release","AddAttachedSurface","AddOverlayDirtyRect","Blt","BltBatch","BltFast",
    "DeleteAttachedSurface","EnumAttachedSurfaces","EnumOverlayZOrders","Flip","GetAttachedSurface","GetBltStatus","GetCaps","GetClipper",
    "GetColorKey","GetDC","GetFlipStatus","GetOverlayPosition","GetPalette","GetPixelFormat","GetSurfaceDesc","Initialize","IsLost","Lock",
    "ReleaseDC","Restore","SetClipper","SetColorKey","SetOverlayPosition","SetPalette","Unlock","UpdateOverlay","UpdateOverlayDisplay",
    "UpdateOverlayZOrder","GetDDInterface","PageLock","PageUnlock","SetSurfaceDesc","SetPrivateData","GetPrivateData","FreePrivateData",
    "GetUniquenessValue","ChangeUniquenessValue","SetPriority","GetPriority","SetLOD","GetLOD"};
  static const int args[]={3,1,1,2,2,6,4,6,3,3,4,3,3,2,2,2,3,2,2,3,2,2,2,3,1,5,2,1,2,3,3,2,2,6,2,3,2,2,2,3,5,4,2,2,1,2,2,2,2};
  std::vector<Method> m;for(int i=0;i<49;i++)m.push_back({n[i],args[i]});
  if(!w||!h){w=mode_w;h=mode_h;}
  if(!bpp)bpp=mode_bpp;
  uint32_t pitch=(w*((bpp+7)/8)+3)&~3u,obj=com_object("IDirectDrawSurface7",m);
  surfaces[obj]={w,h,bpp,pitch,alloc(pitch*h),caps,0};return obj;
}
static void define_surfaces(){
  def("IDirectDraw7::CreateSurface",4,[](uint32_t*a){uint32_t d=a[1],fl=rd32(d+4),caps=rd32(d+104);
    uint32_t h=(fl&2)?rd32(d+8):0,w=(fl&4)?rd32(d+12):0,bpp=(fl&0x1000)?rd32(d+84):0;
    if(w>4096||h>4096)return 0x80070057u;
    uint32_t obj=make_surface(w,h,bpp,caps);
    if(caps&8)surfaces[obj].back=make_surface(w,h,bpp,(caps&~0x200u)|4);   // flip chain
    printf("    CreateSurface %ux%u %u bpp caps %08x\n",surfaces[obj].w,surfaces[obj].h,surfaces[obj].bpp,caps);
    wr32(a[2],obj);return 0u;});
  def("IDirectDrawSurface7::GetAttachedSurface",3,[](uint32_t*a){uint32_t b=surfaces[a[0]].back;wr32(a[2],b);return b?0u:0x887600ffu;});
  def("IDirectDrawSurface7::Lock",5,[](uint32_t*a){fill_desc(surfaces[a[0]],a[2]);return 0u;});
  def("IDirectDrawSurface7::GetSurfaceDesc",2,[](uint32_t*a){fill_desc(surfaces[a[0]],a[1]);return 0u;});
  def("IDirectDrawSurface7::GetPixelFormat",2,[](uint32_t*a){uint32_t d=alloc(124);fill_desc(surfaces[a[0]],d);memcpy(g_mem+a[1],g_mem+d+72,32);return 0u;});
  for(auto&p:std::initializer_list<std::pair<const char*,int>>{{"Unlock",2},{"Release",1},{"IsLost",1},{"Restore",1},{"SetClipper",2},
      {"SetColorKey",3},{"BltFast",6},{"AddAttachedSurface",2}}){
    static std::vector<std::string> keep;keep.reserve(32);keep.push_back(std::string("IDirectDrawSurface7::")+p.first);ok(keep.back().c_str(),p.second);}
}

// Direct3D 7 device: state changes are accepted, nothing is rasterised yet
static void define_device(){
  static const char*n[]={"QueryInterface","AddRef","Release","GetCaps","EnumTextureFormats","BeginScene","EndScene","GetDirect3D",
    "SetRenderTarget","GetRenderTarget","Clear","SetTransform","GetTransform","SetViewport","MultiplyTransform","GetViewport",
    "SetMaterial","GetMaterial","SetLight","GetLight","SetRenderState","GetRenderState","BeginStateBlock","EndStateBlock","PreLoad",
    "DrawPrimitive","DrawIndexedPrimitive","SetClipStatus","GetClipStatus","DrawPrimitiveStrided","DrawIndexedPrimitiveStrided",
    "DrawPrimitiveVB","DrawIndexedPrimitiveVB","ComputeSphereVisibility","GetTexture","SetTexture","GetTextureStageState",
    "SetTextureStageState","ValidateDevice","ApplyStateBlock","CaptureStateBlock","DeleteStateBlock","CreateStateBlock","Load",
    "LightEnable","GetLightEnable","SetClipPlane","GetClipPlane","GetInfo"};
  static const int args[]={3,1,1,2,3,1,1,2,3,2,7,3,3,2,3,2,2,2,3,3,3,3,1,2,2,6,8,2,2,6,8,6,8,6,3,3,4,4,2,2,2,2,3,6,3,3,3,3,4};
  static std::vector<Method> dev;for(int i=0;i<49;i++)dev.push_back({n[i],args[i]});
  def("IDirect3D7::CreateDevice",4,[](uint32_t*a){wr32(a[3],com_object("IDirect3DDevice7",dev));puts("    Direct3D device created");return 0u;});
  static std::vector<std::string> keep;keep.reserve(64);
  for(const char*m:{"Release","BeginScene","EndScene","SetRenderTarget","Clear","SetTransform","SetViewport","SetMaterial","SetLight",
      "SetRenderState","SetTexture","SetTextureStageState","LightEnable","SetClipPlane","PreLoad","Load","SetClipStatus"}){
    int k=0;while(strcmp(n[k],m))k++;keep.push_back(std::string("IDirect3DDevice7::")+m);ok(keep.back().c_str(),args[k]);}
  def("IDirect3DDevice7::GetCaps",2,[](uint32_t*a){if(!device_desc)return 0x80004005u;memcpy(g_mem+a[1],g_mem+device_desc,236);return 0u;});
  // draw calls are only counted for now: primitive type, vertex format and vertex count
  def("IDirect3DDevice7::DrawPrimitive",6,[](uint32_t*a){static int n=0;if(n++<5)printf("    DrawPrimitive type %u fvf %x vertices %u\n",a[1],a[2],a[4]);return 0u;});
  def("IDirect3DDevice7::DrawIndexedPrimitive",8,[](uint32_t*a){static int n=0;if(n++<5)printf("    DrawIndexedPrimitive type %u fvf %x vertices %u indices %u\n",a[1],a[2],a[4],a[6]);return 0u;});
  // texture formats: 16-bit 565, 1555, 4444 and 32-bit 8888
  def("IDirect3DDevice7::EnumTextureFormats",3,[](uint32_t*a){static uint32_t pf=alloc(32);
    static const uint32_t f[][6]={{0x40,16,0xf800,0x7e0,0x1f,0},{0x41,16,0x7c00,0x3e0,0x1f,0x8000},{0x41,16,0xf00,0xf0,0xf,0xf000},
      {0x41,32,0xff0000,0xff00,0xff,0xff000000u}};
    for(auto&x:f){wr32(pf,32);wr32(pf+4,x[0]);wr32(pf+8,0);for(int i=1;i<6;i++)wr32(pf+8+4*i,x[i]);if(!guest_call(a[1],{pf,a[2]}))break;}return 0u;});
}

static uint32_t ddraw_obj;
// DirectDraw 7: one display adapter; nothing is drawn yet
static void define_ddraw(){
  static const std::vector<Method> dd={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"Compact",1},{"CreateClipper",4},{"CreatePalette",5},
    {"CreateSurface",4},{"DuplicateSurface",3},{"EnumDisplayModes",5},{"EnumSurfaces",5},{"FlipToGDISurface",1},{"GetCaps",3},
    {"GetDisplayMode",2},{"GetFourCCCodes",3},{"GetGDISurface",2},{"GetMonitorFrequency",2},{"GetScanLine",2},{"GetVerticalBlankStatus",2},
    {"Initialize",2},{"RestoreDisplayMode",1},{"SetCooperativeLevel",3},{"SetDisplayMode",6},{"WaitForVerticalBlank",3},
    {"GetAvailableVidMem",4},{"GetSurfaceFromDC",3},{"RestoreAllSurfaces",1},{"TestCooperativeLevel",1},{"GetDeviceIdentifier",3},
    {"StartModeTest",4},{"EvaluateMode",3}};
  def("DirectDrawEnumerateA",2,[](uint32_t*a){static uint32_t d=str("Primary Display Driver"),n=str("display");guest_call(a[0],{0,d,n,a[1]});return 0u;});
  def("DirectDrawEnumerateExA",3,[](uint32_t*a){static uint32_t d=str("Primary Display Driver"),n=str("display");guest_call(a[0],{0,d,n,a[1],0});return 0u;});
  def("DirectDrawCreateEx",4,[](uint32_t*a){ddraw_obj=com_object("IDirectDraw7",dd);wr32(a[1],ddraw_obj);return 0u;});
  // DDDEVICEIDENTIFIER2: two 512-byte strings followed by numeric identifiers
  def("IDirectDraw7::GetDeviceIdentifier",3,[](uint32_t*a){memset(g_mem+a[1],0,1068);strcpy((char*)g_mem+a[1],"display");
    strcpy((char*)g_mem+a[1]+512,"Primary Display Driver");return 0u;});
  static const std::vector<Method> d3d={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"EnumDevices",3},{"CreateDevice",4},
    {"CreateVertexBuffer",4},{"EnumZBufferFormats",4},{"EvictManagedTextures",1}};
  // the only interface requested from DirectDraw so far is IDirect3D7
  def("IDirectDraw7::QueryInterface",3,[](uint32_t*a){printf("    QueryInterface iid %08x\n",rd32(a[1]));
    if(rd32(a[1])!=0xf5049e77u){wr32(a[2],0);return 0x80004002u;}wr32(a[2],com_object("IDirect3D7",d3d));return 0u;});
  // D3DDEVICEDESC7 (236 bytes) of a plain hardware rasteriser
  def("IDirect3D7::EnumDevices",3,[](uint32_t*a){static uint32_t desc=str("HAL"),name=str("Direct3D HAL"),d=alloc(236);device_desc=d;
    wr32(d,0x00088690);
    for(uint32_t p:{d+4,d+60}){wr32(p,56);for(int i=1;i<14;i++)wr32(p+4*i,0xffffffffu);wr32(p+44,32);wr32(p+48,32);wr32(p+52,1);}
    wr32(d+116,0x500);wr32(d+120,0x400);   // 16 and 32 bit colour, 16 bit depth
    wr32(d+124,1);wr32(d+128,1);wr32(d+132,2048);wr32(d+136,2048);wr32(d+140,2048);wr32(d+144,2048);wr32(d+148,1);
    wr32(d+176,8);wr32(d+180,0x3ffffff);wr16(d+184,8);wr16(d+186,2);wr32(d+188,8);
    static const uint8_t hal[16]={0xe0,0x3d,0xe6,0x84,0xaa,0x46,0xcf,0x11,0x81,0x6f,0x00,0x00,0xc0,0x20,0x15,0x6e};
    memcpy(g_mem+d+196,hal,16);guest_call(a[1],{desc,name,d,a[2]});return 0u;});
  def("IDirect3D7::EnumZBufferFormats",4,[](uint32_t*a){static uint32_t pf=alloc(32);wr32(pf,32);wr32(pf+4,0x400);wr32(pf+12,16);wr32(pf+20,0xffff);
    guest_call(a[2],{pf,a[3]});return 0u;});
  def("IDirectDraw7::EnumDisplayModes",5,[](uint32_t*a){uint32_t d=alloc(124);
    for(auto m:{std::make_pair(640,480),std::make_pair(800,600),std::make_pair(1024,768)})for(int bpp:{16,32}){
      memset(g_mem+d,0,124);wr32(d,124);wr32(d+4,0x141e);wr32(d+8,m.second);wr32(d+12,m.first);wr32(d+16,m.first*bpp/8);wr32(d+24,60);
      wr32(d+72,32);wr32(d+76,0x40);wr32(d+84,bpp);wr32(d+88,bpp==16?0xf800:0xff0000);wr32(d+92,bpp==16?0x7e0:0xff00);wr32(d+96,bpp==16?0x1f:0xff);
      if(!guest_call(a[4],{d,a[3]}))return 0u;}
    return 0u;});
  def("IDirectDraw7::GetAvailableVidMem",4,[](uint32_t*a){for(int i=2;i<4;i++)if(a[i])wr32(a[i],64u<<20);return 0u;});
  // DDCAPS: the caller sets the size; report 3D, blits, colour keys and windowed rendering
  def("IDirectDraw7::GetCaps",3,[](uint32_t*a){for(int i=1;i<3;i++)if(a[i]){uint32_t n=rd32(a[i]);if(n<68||n>512)continue;
    memset(g_mem+a[i]+4,0,n-4);wr32(a[i]+4,0x04400241);wr32(a[i]+8,0x00080000);wr32(a[i]+60,64u<<20);wr32(a[i]+64,64u<<20);}return 0u;});
  // "which surfaces can be created": offer 16 and 32 bit formats to the callback(surface, desc, context)
  def("IDirectDraw7::EnumSurfaces",5,[](uint32_t*a){uint32_t cb=a[4],ctx=a[3],req=a[2];
    uint32_t caps=req?rd32(req+104):0x40,w=req&&(rd32(req+4)&4)?rd32(req+12):256,h=req&&(rd32(req+4)&2)?rd32(req+8):256;
    if(w>4096||h>4096){w=256;h=256;}
    for(uint32_t bpp:{16u,32u}){uint32_t obj=make_surface(w,h,bpp,caps),d=alloc(124);fill_desc(surfaces[obj],d);
      printf("    EnumSurfaces offers %ux%u %u bpp caps %08x\n",w,h,bpp,caps);
      if(!guest_call(cb,{obj,d,ctx}))break;}
    return 0u;});
  // vertex buffers are plain guest memory; size follows from the vertex format
  static std::map<uint32_t,std::pair<uint32_t,uint32_t>> vbs;   // object -> data, bytes
  static const std::vector<Method> vb={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"Lock",4},{"Unlock",1},{"ProcessVertices",8},
    {"GetVertexBufferDesc",2},{"Optimize",3},{"ProcessVerticesStrided",8}};
  def("IDirect3D7::CreateVertexBuffer",4,[](uint32_t*a){uint32_t fvf=rd32(a[1]+8),count=rd32(a[1]+12),pos=fvf&0xe;
    uint32_t size=pos==2?12:pos==4?16:pos>=6?12+4*((pos-4)/2):0;
    if(fvf&0x10)size+=12;if(fvf&0x20)size+=4;if(fvf&0x40)size+=4;if(fvf&0x80)size+=4;
    for(uint32_t i=0;i<((fvf>>8)&15);i++){uint32_t k=(fvf>>(16+2*i))&3;size+=4*(k==0?2:k==1?3:k==2?4:1);}
    if(!size||count>0x100000)return 0x80070057u;
    uint32_t obj=com_object("IDirect3DVertexBuffer7",vb);vbs[obj]={alloc(size*count),size*count};
    printf("    CreateVertexBuffer fvf %x, %u vertices\n",fvf,count);wr32(a[2],obj);return 0u;});
  def("IDirect3DVertexBuffer7::Lock",4,[](uint32_t*a){auto&b=vbs[a[0]];wr32(a[2],b.first);if(a[3])wr32(a[3],b.second);return 0u;});
  ok("IDirect3DVertexBuffer7::Unlock",1);ok("IDirect3DVertexBuffer7::Release",1);ok("IDirect3DVertexBuffer7::Optimize",3);
  def("IDirectDrawSurface7::GetDDInterface",2,[](uint32_t*a){wr32(a[1],ddraw_obj);return 0u;});
  // the screen surface is the first primary one that was created
  def("IDirectDraw7::GetGDISurface",2,[](uint32_t*a){for(auto&q:surfaces)if(q.second.caps&0x200){wr32(a[1],q.first);return 0u;}
    uint32_t obj=make_surface(mode_w,mode_h,mode_bpp,0x200);wr32(a[1],obj);return 0u;});
  ok("IDirectDraw7::FlipToGDISurface",1);
  // gamma control of the screen surface (brightness): keeps the ramp the game sets
  def("IDirectDrawSurface7::QueryInterface",3,[](uint32_t*a){
    static const std::vector<Method> gamma={{"QueryInterface",3},{"AddRef",1},{"Release",1},{"GetGammaRamp",3},{"SetGammaRamp",3}};
    if(rd32(a[1])!=0x69c11c3eu){printf("    surface QueryInterface iid %08x\n",rd32(a[1]));wr32(a[2],0);return 0x80004002u;}
    wr32(a[2],com_object("IDirectDrawGammaControl",gamma));return 0u;});
  static uint8_t ramp[1536];static bool have_ramp;
  def("IDirectDrawGammaControl::GetGammaRamp",3,[](uint32_t*a){if(!have_ramp){for(int c=0;c<3;c++)for(int i=0;i<256;i++)wr16(a[2]+512*c+2*i,i*257);}
    else memcpy(g_mem+a[2],ramp,1536);return 0u;});
  def("IDirectDrawGammaControl::SetGammaRamp",3,[](uint32_t*a){memcpy(ramp,g_mem+a[2],1536);have_ramp=true;return 0u;});
  ok("IDirectDrawGammaControl::Release",1);
  def("IDirectDrawSurface7::AddRef",1,[](uint32_t*){return 2u;});   // surfaces are never destroyed yet
  ok("IDirectDraw7::TestCooperativeLevel",1);
  // count presented frames: reaching this repeatedly means the main loop is running
  static uint32_t frames;
  static auto frame=[](){if(++frames<=3||frames%100==0){printf("    FRAME %u\n",frames);}};
  def("IDirectDrawSurface7::Flip",3,[](uint32_t*){frame();return 0u;});
  def("IDirectDrawSurface7::Blt",6,[](uint32_t*a){if(surfaces[a[0]].caps&0x200)frame();return 0u;});
  ok("IDirectDrawSurface7::GetFlipStatus",2);ok("IDirectDrawSurface7::GetBltStatus",2);ok("IDirectDraw7::WaitForVerticalBlank",3);
  ok("IDirect3D7::Release",1);
  ok("IDirectDraw7::Release",1);ok("IDirectDraw7::SetCooperativeLevel",3);def("IDirectDraw7::SetDisplayMode",6,[](uint32_t*a){mode_w=a[1];mode_h=a[2];mode_bpp=a[3];printf("    SetDisplayMode %ux%ux%u\n",a[1],a[2],a[3]);return 0u;});ok("IDirectDraw7::RestoreDisplayMode",1);
}
static uint32_t rsrc_base;   // guest address of the resource directory
static uint32_t res_entry(uint32_t dir,uint32_t id){
  uint32_t named=rd16(dir+12),ids=rd16(dir+14);
  for(uint32_t i=0;i<named+ids;i++){uint32_t e=dir+16+8*i;if(id==0xffffffffu||rd32(e)==id)return rd32(e+4);}
  return 0;
}
// string tables (type 6): blocks of 16 length-prefixed UTF-16 strings
static uint32_t load_string(uint32_t id,uint32_t out,uint32_t max){
  if(!max)return 0;wr8(out,0);
  uint32_t t=res_entry(rsrc_base,6);if(!t)return 0;
  uint32_t b=res_entry(rsrc_base+(t&0x7fffffffu),id/16+1);if(!b)return 0;
  uint32_t l=res_entry(rsrc_base+(b&0x7fffffffu),0xffffffffu);if(!l)return 0;
  uint32_t p=0x400000+rd32(rsrc_base+l);
  for(uint32_t i=0;i<id%16;i++)p+=2+2*rd16(p);
  uint32_t n=rd16(p);if(n>=max)n=max-1;
  for(uint32_t i=0;i<n;i++)wr8(out+i,rd16(p+2+2*i));
  wr8(out+n,0);return n;
}
static void define(){
  static uint32_t cmd,env,exe;
  cmd=str("zanthp.exe -zanzarah");   // the launcher normally passes this argument
  env=alloc(4);exe=str("C:\\ZanZarah\\System\\zanthp.exe");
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
  def("HeapFree",3,[](uint32_t*a){release(a[2]);return 1u;});
  def("HeapSize",3,[](uint32_t*a){return sizes[a[2]];});
  def("HeapReAlloc",4,[](uint32_t*a){uint32_t p=alloc(a[3]),o=sizes[a[2]];if(p){memcpy(g_mem+p,g_mem+a[2],o<a[3]?o:a[3]);release(a[2]);}return p;});
  def("VirtualAlloc",4,[](uint32_t*a){return a[0]?a[0]:alloc(a[1]);});
  def("VirtualFree",3,[](uint32_t*a){if(a[2]&0x8000)release(a[0]);return 1u;});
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
  // read-only files, served from the directory given as the second argument (the game's System folder)
  def("CreateFileA",7,[](uint32_t*a){std::string p=cstr(a[0]);for(auto&ch:p)if(ch=='\\')ch='/';
    FILE*f=((a[1]&0x40000000u)||p.find(':')!=std::string::npos)?nullptr:fopen(resolve(curdir.empty()?p:curdir+"/"+p).c_str(),"rb");
    printf("    CreateFileA(%.260s) -> %s\n",cstr(a[0]),f?"ok":"not found");
    if(!f){last_error=2;return 0xffffffffu;}files[file_next]=f;return file_next++;});
  def("ReadFile",5,[](uint32_t*a){auto it=files.find(a[0]);if(it==files.end()||(uint64_t)a[1]+a[2]>SPACE)return 0u;
    long at=ftell(it->second);uint32_t n=fread(g_mem+a[1],1,a[2],it->second);if(getenv("ZZ_FILES"))fprintf(stderr,"R %x at %ld want %u got %u\n",a[0],at,a[2],n);if(a[3])wr32(a[3],n);return 1u;});
  def("SetFilePointer",4,[](uint32_t*a){auto it=files.find(a[0]);if(it==files.end()||a[3]>2)return 0xffffffffu;
    if(getenv("ZZ_FILES"))fprintf(stderr,"S %x %d from %u hi %x\n",a[0],(int32_t)a[1],a[3],a[2]);fseek(it->second,(int32_t)a[1],a[3]);return (uint32_t)ftell(it->second);});
  def("GetFileSize",2,[](uint32_t*a){auto it=files.find(a[0]);if(it==files.end())return 0xffffffffu;FILE*f=it->second;
    long p=ftell(f);fseek(f,0,SEEK_END);uint32_t n=ftell(f);fseek(f,p,SEEK_SET);if(a[1])wr32(a[1],0);return n;});
  def("CloseHandle",1,[](uint32_t*a){auto it=files.find(a[0]);if(it!=files.end()){fclose(it->second);files.erase(it);}return 1u;});
  def("DebugBreak",0,[](uint32_t*){puts("    DebugBreak: the game reported an internal error");exit(5);return 0u;});
  def("GetTickCount",0,[](uint32_t*){timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint32_t)(t.tv_sec*1000+t.tv_nsec/1000000);});
  def("QueryPerformanceFrequency",1,[](uint32_t*a){wr<uint64_t>(a[0],1000000);return 1u;});
  def("QueryPerformanceCounter",1,[](uint32_t*a){timespec t;clock_gettime(CLOCK_MONOTONIC,&t);wr<uint64_t>(a[0],(uint64_t)t.tv_sec*1000000+t.tv_nsec/1000);return 1u;});
  // no window or input yet: report that no key is pressed
  def("GetAsyncKeyState",1,[](uint32_t*){return 0u;});
  def("GetKeyState",1,[](uint32_t*){return 0u;});
  // placeholder window system: fake handles, nothing is drawn
  def("LoadCursorA",2,[](uint32_t*){return 0x5001u;});
  def("LoadIconA",2,[](uint32_t*){return 0x5002u;});
  def("GetStockObject",1,[](uint32_t*){return 0x5003u;});
  def("RegisterClassA",1,[](uint32_t*){return 0xC001u;});
  def("RegisterClassExA",1,[](uint32_t*){return 0xC001u;});
  def("CreateWindowExA",12,[](uint32_t*){puts("    window requested");return 0x6000u;});
  def("ShowWindow",2,[](uint32_t*){return 0u;});
  def("UpdateWindow",1,[](uint32_t*){return 1u;});
  def("SetFocus",1,[](uint32_t*){return 0u;});
  def("GetSystemMetrics",1,[](uint32_t*a){return a[0]==0?640u:a[0]==1?480u:0u;});
  def("ShowCursor",1,[](uint32_t*){return 0u;});
  // writes are only shown in the console, nothing on disk is changed
  def("WriteFile",5,[](uint32_t*a){if((uint64_t)a[1]+a[2]<=SPACE)printf("    game writes: %.*s\n",(int)(a[2]<400?a[2]:400),cstr(a[1]));
    if(a[3])wr32(a[3],a[2]);return 1u;});
  // show the message in the console and answer "OK"
  def("MessageBoxA",4,[](uint32_t*a){printf("    MessageBox: [%.100s] %.400s\n",a[2]?cstr(a[2]):"",a[1]?cstr(a[1]):"");return 1u;});
  // current directory: kept relative to the System folder, shown to the game as a Windows path
  def("GetCurrentDirectoryA",2,[](uint32_t*a){std::string d="C:\\ZanZarah\\System";if(!curdir.empty()){std::string c=curdir;for(auto&ch:c)if(ch=='/')ch='\\';d+="\\"+c;}
    uint32_t n=d.size();if(a[0]<=n)return n+1;memcpy(g_mem+a[1],d.c_str(),n+1);return n;});
  def("SetCurrentDirectoryA",1,[](uint32_t*a){std::string p=cstr(a[0]);for(auto&ch:p)if(ch=='\\')ch='/';
    const std::string root="C:/ZanZarah/System";
    if(!strncasecmp(p.c_str(),root.c_str(),root.size())){p=p.substr(root.size());while(!p.empty()&&p[0]=='/')p.erase(0,1);curdir=p;}
    else if(p.find(':')!=std::string::npos)return 0u;
    else curdir=curdir.empty()?p:curdir+"/"+p;
    printf("    SetCurrentDirectory(%.200s)\n",cstr(a[0]));return 1u;});
  def("GetDateFormatA",6,[](uint32_t*a){const char*d="28.12.2026";uint32_t n=strlen(d)+1;if(!a[5])return n;if(a[5]<n)return 0u;memcpy(g_mem+a[4],d,n);return n;});
  def("GetTimeFormatA",6,[](uint32_t*a){const char*d="12:00:00";uint32_t n=strlen(d)+1;if(!a[5])return n;if(a[5]<n)return 0u;memcpy(g_mem+a[4],d,n);return n;});
  def("DestroyWindow",1,[](uint32_t*){return 1u;});
  // directory search: WIN32_FIND_DATAA is 320 bytes (attributes, size at 28/32, name at 44)
  static std::map<uint32_t,std::pair<std::vector<std::string>,size_t>> finds;static std::map<uint32_t,std::string> finddir;
  static auto fill=[](uint32_t h,uint32_t out){auto&q=finds[h];if(q.second>=q.first.size()){last_error=18;return 0u;}
    std::string n=q.first[q.second++],full=finddir[h]+"/"+n;struct stat st{};stat(full.c_str(),&st);
    memset(g_mem+out,0,320);wr32(out,S_ISDIR(st.st_mode)?0x10:0x80);wr32(out+32,(uint32_t)st.st_size);
    memcpy(g_mem+out+44,n.c_str(),n.size()<259?n.size():259);return 1u;};
  def("FindFirstFileA",2,[](uint32_t*a){std::string p=cstr(a[0]);printf("    FindFirstFileA(%.200s)\n",p.c_str());
    for(auto&ch:p)if(ch=='\\')ch='/';if(p.find(':')!=std::string::npos){last_error=3;return 0xffffffffu;}
    size_t cut=p.rfind('/');std::string dir=cut==std::string::npos?"":p.substr(0,cut),mask=p.substr(cut==std::string::npos?0:cut+1);
    if(mask=="*.*")mask="*";
    std::string real=resolve(curdir.empty()?dir:curdir+"/"+dir);std::vector<std::string> hits;
    if(DIR*d=opendir(real.c_str())){while(dirent*e=readdir(d))if(!fnmatch(mask.c_str(),e->d_name,FNM_CASEFOLD))hits.push_back(e->d_name);closedir(d);}
    std::sort(hits.begin(),hits.end(),[](const std::string&x,const std::string&y){return strcasecmp(x.c_str(),y.c_str())<0;});
    if(hits.empty()){last_error=2;return 0xffffffffu;}
    uint32_t h=file_next++;finds[h]={hits,0};finddir[h]=real;fill(h,a[1]);return h;});
  def("FindNextFileA",2,[](uint32_t*a){return finds.count(a[0])?fill(a[0],a[1]):0u;});
  def("FindClose",1,[](uint32_t*a){finds.erase(a[0]);finddir.erase(a[0]);return 1u;});
  static auto systime=[](uint32_t out,bool local){time_t now=time(nullptr);tm t{};if(local)localtime_r(&now,&t);else gmtime_r(&now,&t);
    int v[8]={t.tm_year+1900,t.tm_mon+1,t.tm_wday,t.tm_mday,t.tm_hour,t.tm_min,t.tm_sec,0};for(int i=0;i<8;i++)wr16(out+2*i,v[i]);return 0u;};
  def("GetSystemTime",1,[](uint32_t*a){return systime(a[0],false);});
  def("GetLocalTime",1,[](uint32_t*a){return systime(a[0],true);});
  def("LoadStringA",4,[](uint32_t*a){return load_string(a[1],a[2],a[3]);});
  // dialogs are not shown, but their procedure runs: WM_INITDIALOG, then the user "presses OK"
  static uint32_t dlg_result;static bool dlg_done;
  def("DialogBoxParamA",5,[](uint32_t*a){uint32_t proc=a[3],param=a[4];dlg_done=false;dlg_result=1;
    printf("    dialog %u: running procedure %08x\n",a[1],proc);
    guest_call(proc,{0x7000,0x110,0,param});
    if(!dlg_done)guest_call(proc,{0x7000,0x111,1,0});
    printf("    dialog closed, result %u\n",dlg_result);return dlg_result;});
  // dialog controls: each gets a fake handle; lists answer with their first entry
  def("GetDlgItem",2,[](uint32_t*a){return 0x7100u+a[1];});
  def("SendMessageA",4,[](uint32_t*a){static std::map<uint32_t,uint32_t> count,sel;static std::map<uint64_t,uint32_t> data;
    uint32_t h=a[0],m=a[1];if(m==0x143){return count[h]++;}if(m==0x146)return count[h];
    if(m==0x14e){sel[h]=a[2];return a[2];}if(m==0x147)return sel[h];
    if(m==0x151){data[((uint64_t)h<<32)|a[2]]=a[3];return 0u;}if(m==0x150)return data[((uint64_t)h<<32)|a[2]];return 0u;});
  def("SendDlgItemMessageA",5,[](uint32_t*a){uint32_t b[4]={0x7100u+a[1],a[2],a[3],a[4]};return api["SendMessageA"].fn(b);});
  def("SetWindowTextA",2,[](uint32_t*){return 1u;});
  def("SetDlgItemTextA",3,[](uint32_t*){return 1u;});
  def("CheckDlgButton",3,[](uint32_t*){return 1u;});
  def("CheckRadioButton",4,[](uint32_t*){return 1u;});
  def("IsDlgButtonChecked",2,[](uint32_t*){return 0u;});
  def("EnableWindow",2,[](uint32_t*){return 0u;});
  // modeless child dialog (tab page): run its WM_INITDIALOG and hand out a fake window
  def("CreateDialogParamA",5,[](uint32_t*a){static uint32_t next=0x7800;uint32_t h=next++,proc=a[3],param=a[4];
    printf("    child dialog %u: procedure %08x\n",a[1],proc);if(proc)guest_call(proc,{h,0x110,0,param});return h;});
  def("DestroyWindow",1,[](uint32_t*){return 1u;});
  // dialog timers never fire: the dialog is closed right away
  def("SetTimer",4,[](uint32_t*a){return a[1]?a[1]:1u;});
  def("KillTimer",2,[](uint32_t*){return 1u;});
  def("ShowWindow",2,[](uint32_t*){return 0u;});
  def("InvalidateRect",3,[](uint32_t*){return 1u;});
  def("EndDialog",2,[](uint32_t*a){dlg_done=true;dlg_result=a[1];return 1u;});
  // window bookkeeping: one fake window, no messages arrive yet
  static std::map<int,uint32_t> winlong;
  def("SetWindowLongA",3,[](uint32_t*a){uint32_t old=winlong[(int)a[1]];winlong[(int)a[1]]=a[2];return old;});
  def("GetWindowLongA",2,[](uint32_t*a){return winlong[(int)a[1]];});
  def("SetWindowPos",7,[](uint32_t*){return 1u;});
  def("MoveWindow",6,[](uint32_t*){return 1u;});
  def("AdjustWindowRect",3,[](uint32_t*){return 1u;});
  def("GetClientRect",2,[](uint32_t*a){wr32(a[1],0);wr32(a[1]+4,0);wr32(a[1]+8,640);wr32(a[1]+12,480);return 1u;});
  def("GetWindowRect",2,[](uint32_t*a){wr32(a[1],0);wr32(a[1]+4,0);wr32(a[1]+8,640);wr32(a[1]+12,480);return 1u;});
  def("ClientToScreen",2,[](uint32_t*){return 1u;});
  def("PeekMessageA",5,[](uint32_t*){return 0u;});
  def("TranslateMessage",1,[](uint32_t*){return 0u;});
  def("DispatchMessageA",1,[](uint32_t*){return 0u;});
  def("Sleep",1,[](uint32_t*a){usleep(a[0]>100?100000:a[0]*1000);return 0u;});
  def("GetUserNameA",2,[](uint32_t*a){const char*u="player";uint32_t n=strlen(u)+1,cap=rd32(a[1]);wr32(a[1],n);if(cap<n)return 0u;memcpy(g_mem+a[0],u,n);return 1u;});
  def("GetComputerNameA",2,[](uint32_t*a){const char*u="PC";uint32_t n=strlen(u),cap=rd32(a[1]);if(cap<n+1){wr32(a[1],n+1);return 0u;}memcpy(g_mem+a[0],u,n+1);wr32(a[1],n);return 1u;});
  def("timeGetTime",0,[](uint32_t*){timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint32_t)(t.tv_sec*1000+t.tv_nsec/1000000);});
  ok("timeBeginPeriod",1);ok("timeEndPeriod",1);
  def("GetCursorPos",1,[](uint32_t*a){wr32(a[0],320);wr32(a[0]+4,240);return 1u;});   // mouse rests in the middle
  def("SetCursorPos",2,[](uint32_t*){return 1u;});
  def("ScreenToClient",2,[](uint32_t*){return 1u;});
  def("ClipCursor",1,[](uint32_t*){return 1u;});
  // our single fake window is always on top and focused
  def("GetTopWindow",1,[](uint32_t*){return 0x6000u;});
  def("GetForegroundWindow",0,[](uint32_t*){return 0x6000u;});
  def("GetActiveWindow",0,[](uint32_t*){return 0x6000u;});
  def("GetFocus",0,[](uint32_t*){return 0x6000u;});
  // Miles memory helpers must return real memory, not the generic stub value
  def("_AIL_mem_alloc_lock@4",1,[](uint32_t*a){return alloc(a[0]);});
  def("_AIL_mem_free_lock@4",1,[](uint32_t*a){release(a[0]);return 0u;});
  def("CreateMutexA",3,[](uint32_t*){last_error=0;return 0x2000u;});
}

void external(Cpu&c,uint32_t t){
  uint32_t k=(t-IMPORTS)/4;
  if(t==0&&getenv("ZZ_DBG")){uint32_t o=rd32(0x607580),x=rd32(0x61af20);printf("DBG obj %08x off %08x slot %08x\n",o,x,rd32(o+x+4));// guest call chain: stack words that follow a call instruction
      printf("chain:");for(uint32_t p=c.esp;p<STACK_TOP&&p<c.esp+0x2000;p+=4){uint32_t v=rd32(p);
        if(v>0x401005&&v<0x590000&&(rd8(v-5)==0xe8||rd8(v-2)==0xff||rd8(v-3)==0xff||rd8(v-6)==0xff))printf(" %06x",v);}puts("");for(auto&q:surfaces)if(q.second.caps&0x2000||q.second.back)printf(" surf %08x caps %x back %08x\n",q.first,q.second.caps,q.second.back);}
  if(t<IMPORTS||k>=names.size()){printf("STOP: indirect call to unknown address %08x (called from %08x)\n",t,rd32(c.esp));exit(2);}
  // Miles sound system, silent for now. "_AIL_name@N" takes N bytes of arguments (stdcall)
  size_t at=names[k].rfind('@');
  if(names[k].rfind("_AIL_",0)==0&&at!=std::string::npos&&!api.count(names[k])){
    static std::map<std::string,int> seen;if(!seen[names[k]]++)printf("  sound stub %s\n",names[k].c_str());
    // "nothing left" for enumerations and channel allocation: the game asks until it gets zero
    c.eax=(names[k].find("_enumerate_")!=std::string::npos||names[k].find("_allocate_")!=std::string::npos)?0:1;
    c.esp+=4+atoi(names[k].c_str()+at+1);return;}
  // Bink video, not played: opening a video fails (returns 0) so the game can skip it
  if(names[k].rfind("_Bink",0)==0&&names[k].rfind('@')!=std::string::npos&&!api.count(names[k])){
    static std::map<std::string,int> seenb;if(!seenb[names[k]]++)printf("  video stub %s\n",names[k].c_str());
    c.eax=0;c.esp+=4+atoi(names[k].c_str()+names[k].rfind('@')+1);return;}
  auto it=api.find(names[k]);
  if(it==api.end()){printf("STOP: import not implemented: %s (called from %08x)\n",names[k].c_str(),rd32(c.esp));exit(3);}
  uint32_t a[12];for(int i=0;i<it->second.args;i++)a[i]=rd32(c.esp+4+4*i);
  static const bool trace=getenv("ZZ_TRACE");
  if(trace)printf("  api %s\n",names[k].c_str());
  if(trace){printf("    args");for(int i=0;i<it->second.args;i++)printf(" %08x",a[i]);printf(" from %06x\n",rd32(c.esp));}
  cur_cpu=&c;c.eax=it->second.fn(a);c.esp+=4+4*it->second.args;
}

int main(int argc,char**argv){
  setvbuf(stdout,nullptr,_IOLBF,0);
  if(argc<2){puts("usage: host zanthp.exe [game System folder]");return 1;}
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
  if(argc>2)gamedir=argv[2];
  rsrc_base=base+u32(opt+112);
  {struct sigaction sa{};sa.sa_sigaction=on_fault;sa.sa_flags=SA_SIGINFO;sigaction(SIGSEGV,&sa,nullptr);
   size_t h=opt+u16(pe+20);for(uint32_t i=0;i<u16(pe+6);i++,h+=40)if(!memcmp(&file[h],".rdata",6)){
     uint32_t va=base+u32(h+12),end=va+u32(h+8);va=(va+4095)&~4095u;end&=~4095u;
     uint32_t iat=base+u32(opt+96+12*8);va=iat&~4095u;mprotect(g_mem+va,end-va,PROT_READ);}}
  mprotect(g_mem,0x10000,PROT_NONE);   // null pointers must fault, as on Windows
  if(const char*w=getenv("ZZ_WATCH")){g_watch=strtoul(w,nullptr,16);if(getenv("ZZ_WATCH_LEN"))g_watch_len=atoi(getenv("ZZ_WATCH_LEN"));}
  define();
  define_dinput();
  define_ddraw();
  define_surfaces();
  define_device();
  define_network();
  { // CNetWatch is used through its vtable: slot 4 returns the time in milliseconds (thiscall, no stack arguments)
    std::vector<Method> w;static const char*n[]={"m0","m1","m2","m3","GetTime","m5","m6","m7"};for(auto x:n)w.push_back({x,0});
    static uint32_t watch_obj=com_object("CNetWatch",w);
    api["CNetWatch::GetTime"]={0,[](uint32_t*){timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint32_t)(t.tv_sec*1000+t.tv_nsec/1000000);}};
    api["?Now@CNetWatch@@SAAAV1@XZ"].fn=[](uint32_t*){return watch_obj;};
  }
  Cpu c={};c.esp=STACK_TOP-16;c.fs=TEB;
  wr32(TEB,0xffffffffu);wr32(TEB+4,STACK_TOP);wr32(TEB+8,STACK_TOP-0x100000);wr32(TEB+0x18,TEB);
  wr32(c.esp,0xdeadbeefu);
  printf("start at %08x\n",entry);
  try{dispatch(c,entry);}catch(Trap&t){printf("STOP: trap at %08x (untranslated function or bad target)\n",t.target);return 4;}
  puts("returned from entry point");return 0;
}
