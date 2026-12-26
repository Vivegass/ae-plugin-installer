// W1g native registered leaf admission. This TU uses the frozen W1d handle/ACL helpers.
// Production compile: x64 /MT /std:c++17 /EHsc /guard:cf, /link /DEPENDENTLOADFLAG:0x800.
// No process/UAC/GUI, shell, registry mutation, file rename or delete exists on this path.
// No shipped release profile. The distributor would have to attest a *specific* product,
// component, file digest and permission to isolate this individual shared-host plug-in.
#if defined(PI_W1G_FIXTURE) != defined(PI_NATIVE_EMBED_FOR_TEST)
#error Separate fixture and real admission
#endif
#if defined(PI_W1G_FIXTURE) && defined(PI_W1G_DISTRIBUTOR_PROFILE)
#error Fixture and independently distributed admission profile cannot coexist
#endif
#include "broker_bootstrap.cpp"
#if defined(PI_PANEL) && defined(PI_CATALOG)
#include <xmllite.h>
#include <shlwapi.h>
#pragma comment(lib,"xmllite.lib")
#pragma comment(lib,"shlwapi.lib")
#endif
#include <msi.h>
#include <msiquery.h>
#include <array>
#include <cstdint>
#pragma comment(lib,"msi.lib")
namespace pi::w1g {
constexpr uint32_t borders_slot=0x50494201u;
// core.py: MEDIACORE; Adobe's Windows media plug-in folder is *below* Adobe/Common in Program Files.
static const KNOWNFOLDERID& machine_anchor(){return FOLDERID_ProgramFilesX64;}
static constexpr const wchar_t* segments[]={L"Adobe",L"Common",L"Plug-ins",L"7.0",L"MediaCore",L"BorisFX",L"Continuum"};
#ifdef PI_SINGLE_ARTIFACT
static constexpr const wchar_t* registered_leaf=pi_single::basename;
#else
static constexpr const wchar_t* registered_leaf=L"Borders.aex";
#endif
using ID=std::array<uint8_t,16>;
struct Key{uint64_t volume;ID file;};
static bool same(const Key&a,const Key&b){return a.volume==b.volume&&a.file==b.file;}
struct State{Key parent,file;uint64_t size;int64_t created,written;DWORD attributes;std::string sha;};
static bool same(const State&a,const State&b){return same(a.parent,b.parent)&&same(a.file,b.file)&&a.size==b.size&&a.created==b.created&&
 a.written==b.written&&a.attributes==b.attributes&&a.sha==b.sha;}
struct Profile{const wchar_t* product;const wchar_t* component;const char* sha;bool individual_quarantine_supported;};
static void guid(const wchar_t* input){require(input);std::wstring s=input;require(s.size()==38&&s[0]==L'{'&&s[37]==L'}');
 for(size_t i=1;i<37;i++){auto c=s[i];if(i==9||i==14||i==19||i==24)require(c==L'-');else require((c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'F'));}}
static void profile(const Profile&p){guid(p.product);guid(p.component);require(wcscmp(p.product,p.component)!=0&&p.sha&&p.individual_quarantine_supported);
 std::string s=p.sha;require(s.size()==64&&s.find_first_not_of("0123456789abcdef")==s.npos&&s!=std::string(64,'0'));}
static Key identity(HANDLE h,bool directory){
 verify_shape(h,directory);streams(h,directory);FILE_ID_INFO f{};wchar_t fmt[16]{};
 require(GetFileType(h)==FILE_TYPE_DISK&&GetVolumeInformationByHandleW(h,nullptr,0,nullptr,nullptr,nullptr,fmt,16)&&wcscmp(fmt,L"NTFS")==0&&
 GetFileInformationByHandleEx(h,FileIdInfo,&f,sizeof(f))&&f.VolumeSerialNumber);Key k{f.VolumeSerialNumber,{}};
 memcpy(k.file.data(),f.FileId.Identifier,16);require(k.file!=ID{});return k;
}
static std::wstring dos(HANDLE h){wchar_t data[32768]{};auto n=GetFinalPathNameByHandleW(h,data,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
 require(n>7&&n<32768);std::wstring name(data,n);require(name.rfind(L"\\\\?\\",0)==0&&name[4]>=L'A'&&name[4]<=L'Z'&&name[5]==L':'&&name[6]==L'\\'&&
 name.find(L':',6)==name.npos);return name.substr(4);}
// Keep the registered parent itself non-deletable. A transaction needs add-file on
// THIS directory for a later no-replace restore. Sharing WRITE for this one directory
// permits NTFS's child-name insertion, not renaming or replacing the held directory.
// Ancestors and the selected AEX retain their stricter sharing; protected ACL still applies.
static Handle transfer_parent(HANDLE root){
 constexpr wchar_t name[]=L"Continuum";UNICODE_STRING u{};u.Length=u.MaximumLength=sizeof(name)-sizeof(wchar_t);u.Buffer=const_cast<PWSTR>(name);
 OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&u,0,root,nullptr);HANDLE out{};IO_STATUS_BLOCK io{};
 auto nt=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(nt);
 require(nt(&out,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_ADD_FILE|FILE_READ_ATTRIBUTES|SYNCHRONIZE,&oa,&io,nullptr,0,
  FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_OPEN,FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|FILE_DIRECTORY_FILE,nullptr,0)==0&&out);return Handle(out);
}
#ifdef PI_PANEL
#include "panel_tree.hpp"
#endif
static Handle exact_leaf(HANDLE dir,bool want_move){
 // Caller never supplies this basename. Retain the same FILE object on which admission ran.
 const wchar_t* n=registered_leaf;UNICODE_STRING us{};us.Length=us.MaximumLength=USHORT(wcslen(n)*sizeof(wchar_t));us.Buffer=const_cast<PWSTR>(n);
 OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&us,0,dir,nullptr);IO_STATUS_BLOCK io{};HANDLE out{};
 auto nt=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(nt);
 DWORD access=READ_CONTROL|FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE|(want_move?DELETE:0);
#ifdef PI_PANEL
 constexpr DWORD shape=FILE_DIRECTORY_FILE;
#else
 constexpr DWORD shape=FILE_NON_DIRECTORY_FILE;
#endif
 require(nt(&out,access,&oa,&io,nullptr,0,FILE_SHARE_READ,FILE_OPEN,FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|shape,nullptr,0)==0&&out);return Handle(out);
}
static State read(HANDLE parent,HANDLE f){
#ifdef PI_PANEL
 FILE_STANDARD_INFO info{};require(GetFileInformationByHandleEx(f,FileStandardInfo,&info,sizeof(info)));
 if(info.Directory)return panel_state(parent,f);
#endif
 auto a=identity(parent,true),b=identity(f,false);require(a.volume==b.volume&&!same(a,b));
 FILE_BASIC_INFO before{},after{};FILE_STANDARD_INFO st{};LARGE_INTEGER p{};require(GetFileInformationByHandleEx(f,FileBasicInfo,&before,sizeof(before))&&
 GetFileInformationByHandleEx(f,FileStandardInfo,&st,sizeof(st))&&st.EndOfFile.QuadPart>0&&st.EndOfFile.QuadPart<=128LL*1024*1024&&SetFilePointerEx(f,p,nullptr,FILE_BEGIN));
 uint64_t bytes=0;auto sha=digest(f,bytes);require(bytes==uint64_t(st.EndOfFile.QuadPart)&&GetFileInformationByHandleEx(f,FileBasicInfo,&after,sizeof(after))&&
 before.CreationTime.QuadPart==after.CreationTime.QuadPart&&before.LastWriteTime.QuadPart==after.LastWriteTime.QuadPart&&before.FileAttributes==after.FileAttributes&&same(identity(f,false),b));
 return{a,b,bytes,after.CreationTime.QuadPart,after.LastWriteTime.QuadPart,after.FileAttributes,std::move(sha)};}
struct Ticket{uint32_t slot;State observed;}; // stale-selection veto only, never authorization
struct MsiWitness{bool installed,exclusive_machine_client;std::wstring product,component,keypath;};
class Capability;
template<class Acl>static Capability resolve(Lease,const Profile&,const MsiWitness&,uint32_t,const Ticket*,Acl);
class Capability{
 Lease chain_;Handle item_;State state_;std::wstring product_,component_;bool movable_;
 // Only the issuer that verified the exact MSI witness, keypath, digest and retained
 // source can join these facts. Never store pointers into caller-owned Profile strings.
 Capability(Lease chain,Handle item,State state,const MsiWitness& receipt,bool allowed_move):
  chain_(std::move(chain)),item_(std::move(item)),state_(std::move(state)),
  product_(receipt.product),component_(receipt.component),movable_(allowed_move){}
 template<class Acl>friend Capability resolve(Lease,const Profile&,const MsiWitness&,uint32_t,const Ticket*,Acl);
public:
 Capability(const Capability&)=delete;Capability(Capability&&)=default;
 HANDLE file()const{return item_.h;}HANDLE parent()const{return chain_.handles.back().h;}const State& observed()const{return state_;}
 bool movable()const{return movable_;}
 Profile admitted_profile()const{return{product_.c_str(),component_.c_str(),state_.sha.c_str(),true};}
};
static MsiWitness msi_witness(const Profile&p){
 wchar_t state[8]{};DWORD len=8;require(MsiGetProductInfoExW(p.product,nullptr,MSIINSTALLCONTEXT_MACHINE,L"State",state,&len)==ERROR_SUCCESS&&
 len==1&&state[0]==L'5');wchar_t out[32768]{};DWORD n=32768;
 require(MsiGetComponentPathExW(p.product,p.component,nullptr,MSIINSTALLCONTEXT_MACHINE,out,&n)==INSTALLSTATE_LOCAL&&n>3&&n<32768);
 // A registry key path, short path, a path for a different file or different casing will not match the retained file.
 wchar_t owner[39]{};MSIINSTALLCONTEXT context=MSIINSTALLCONTEXT_NONE;
 require(MsiEnumClientsExW(p.component,nullptr,MSIINSTALLCONTEXT_MACHINE,0,owner,&context,nullptr,nullptr)==ERROR_SUCCESS&&
 context==MSIINSTALLCONTEXT_MACHINE&&wcscmp(owner,p.product)==0);
 require(MsiEnumClientsExW(p.component,nullptr,MSIINSTALLCONTEXT_MACHINE,1,owner,&context,nullptr,nullptr)==ERROR_NO_MORE_ITEMS);
 return{true,true,p.product,p.component,std::wstring(out,n)};
}
static Lease known_program_files(){
 PWSTR raw=nullptr;auto hr=SHGetKnownFolderPath(machine_anchor(),KF_FLAG_DONT_VERIFY,nullptr,&raw);
 struct Free{PWSTR p;~Free(){CoTaskMemFree(p);}} cleanup{raw};require(SUCCEEDED(hr)&&raw);std::wstring path=raw;
 require(path.size()>3&&path[0]>=L'A'&&path[0]<=L'Z'&&path[1]==L':'&&path[2]==L'\\'&&path.find(L':',2)==path.npos);
 std::wstring drive=path.substr(0,3);wchar_t vg[MAX_PATH]{};require(GetDriveTypeW(drive.c_str())==DRIVE_FIXED&&GetVolumeNameForVolumeMountPointW(drive.c_str(),vg,MAX_PATH));
 Handle vol(CreateFileW(vg,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|READ_CONTROL|SYNCHRONIZE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
 FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));require(vol.valid());auto volume=identity(vol.h,true);ProtectedACL::ancestor(vol.h);
 Lease root;root.handles.push_back(std::move(vol));for(size_t i=3;i<path.size();){auto next=path.find(L'\\',i);auto part=path.substr(i,next==path.npos?next:next-i);
  auto d=relative(root.handles.back().h,part,true);require(identity(d.h,true).volume==volume.volume);
  if(next==path.npos)ProtectedACL{}(d.h);else ProtectedACL::ancestor(d.h);root.handles.push_back(std::move(d));if(next==path.npos)break;i=next+1;}
 require(dos(root.handles.back().h)==path);return root;
}
template<class Acl>static Capability resolve(Lease program_files,const Profile&p,const MsiWitness&w,uint32_t slot,const Ticket* expected,Acl acl){
 require(slot==borders_slot&&(!expected||expected->slot==slot)&&!program_files.handles.empty());profile(p);
 require(w.installed&&w.exclusive_machine_client&&w.product==p.product&&w.component==p.component);
 auto pf_key=identity(program_files.handles.back().h,true);
 for(size_t i=0;i<sizeof(segments)/sizeof(segments[0]);i++){auto part=segments[i];
  const bool last=i+1==sizeof(segments)/sizeof(segments[0]);
  auto next=(last&&expected)?transfer_parent(program_files.handles.back().h):relative(program_files.handles.back().h,part,true);require(identity(next.h,true).volume==pf_key.volume);acl(next.h);program_files.handles.push_back(std::move(next));}
 auto parent=program_files.handles.back().h;auto h=exact_leaf(parent,expected!=nullptr);acl(h.h);auto facts=read(parent,h.h);
 require(w.keypath==dos(h.h)&&facts.sha==p.sha&&(!expected||same(facts,expected->observed)));
 return Capability(std::move(program_files),std::move(h),std::move(facts),w,expected!=nullptr);
}
#if !defined(PI_W1G_FIXTURE)
// An independently reviewed build may embed a release record; it contains trusted
// ProductCode/ComponentId/digest, NOT something inferred from mutable UI/TXT paths.
static const Profile* trusted_profile(uint32_t slot){
#ifdef PI_W1G_DISTRIBUTOR_PROFILE
 static constexpr Profile trusted={
#include <pi_registered_borders_release.inc>
 };
#if !defined(PI_REGISTERED_BORDERS_RELEASE) || PI_REGISTERED_BORDERS_RELEASE!=1 || defined(PI_REGISTERED_BORDERS_FIXTURE)
#error Distributor-issued registered leaf profile required
#endif
 return slot==borders_slot?&trusted:nullptr;
#else
 (void)slot;return nullptr;
#endif
}
static Capability acquire_registered(uint32_t slot,const Ticket* expected){auto p=trusted_profile(slot);require(p&&system32_imports_flag());
 profile(*p);auto w=msi_witness(*p);return resolve(known_program_files(),*p,w,slot,expected,ProtectedACL{});}
Ticket preview_registered(uint32_t slot){auto a=acquire_registered(slot,nullptr);return{slot,a.observed()};}
// Private native broker step; GUI ticket is only a comparison, never a path/capability.
// This does no transfer; authorization, trusted deployment and native consent belong to the caller's separate boundary.
Capability reacquire_registered(const Ticket& stale_veto){return acquire_registered(stale_veto.slot,&stale_veto);}
#endif
} // namespace pi::w1g
