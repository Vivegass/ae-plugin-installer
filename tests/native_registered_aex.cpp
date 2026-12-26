// Separate executable, ordinary user only, no actual Adobe folders / MSI queries.
#define PI_W1G_FIXTURE
#define PI_NATIVE_EMBED_FOR_TEST
#include "../native/registered_aex.cpp"
#define PI_W1F_SYNTHETIC
#include "../native/fixture_transfer.cpp"
#include <filesystem>
#include <iostream>
namespace fs=std::filesystem;namespace g=pi::w1g;namespace f=pi::w1f;
static const char* phase="setup";
static void check(bool b){if(!b)throw 7;}
static fs::path here(){wchar_t out[32768]{};auto n=GetModuleFileNameW(nullptr,out,32768);check(n&&n<32768);return fs::path(out).parent_path();}
static fs::path folder(const fs::path&p){check(CreateDirectoryW(p.c_str(),nullptr));return p;}
static void write_new(const fs::path&p,const void* bytes,DWORD n){pi::Handle h(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
 FILE_ATTRIBUTE_NORMAL,nullptr));check(h.valid());DWORD w=0;check(WriteFile(h.h,bytes,n,&w,nullptr)&&n==w&&FlushFileBuffers(h.h));}
static pi::Handle control(const fs::path&p,bool dir){pi::Handle h(CreateFileW(p.c_str(),dir?(FILE_LIST_DIRECTORY|FILE_ADD_FILE|FILE_READ_ATTRIBUTES|SYNCHRONIZE):
 (FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE),FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
 FILE_FLAG_OPEN_REPARSE_POINT|(dir?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr));check(h.valid());return h;}
static pi::Lease root(const fs::path&p){pi::Lease l;l.handles.push_back(pi::open_fixture_root(p.c_str()));check(l.handles.back().valid());return l;}
struct FixtureAcl {void operator()(HANDLE)const{}}; // the protected-release ACL check is not weakened in the production TU.
static const char blob[]="W1g inert synthetic NTFS bytes";
static constexpr wchar_t product[]=L"{11111111-1111-4111-8111-111111111111}",component[]=L"{22222222-2222-4222-8222-222222222222}";
static std::string pinned_digest(){auto d=f::hash(reinterpret_cast<const BYTE*>(blob),sizeof(blob)-1);std::string r;for(auto b:d){r+="0123456789abcdef"[b>>4];r+="0123456789abcdef"[b&15];}return r;}
#pragma pack(push,1)
struct Wire{uint32_t tag,slot;uint64_t pv,fv;g::ID parent,file;uint64_t size;int64_t created,written;DWORD attributes;char sha[64];};
#pragma pack(pop)
static Wire store(const g::Ticket&t){const auto& k=t.observed;Wire w{0x47314950,t.slot,k.parent.volume,k.file.volume,k.parent.file,k.file.file,
 k.size,k.created,k.written,k.attributes,{}};check(k.sha.size()==sizeof(w.sha));memcpy(w.sha,k.sha.data(),sizeof(w.sha));return w;}
static g::Ticket recover(const fs::path&p){auto h=control(p,false);check(f::size(h.h)==sizeof(Wire));Wire w{};DWORD n=0;
 check(ReadFile(h.h,&w,sizeof(w),&n,nullptr)&&n==sizeof(w)&&w.tag==0x47314950&&w.slot==g::borders_slot);
 return{w.slot,{{w.pv,w.parent},{w.fv,w.file},w.size,w.created,w.written,w.attributes,std::string(w.sha,64)}};}
template<class Fn>static void deny(Fn fn){bool b=false;try{fn();}catch(const pi::Denied&){b=true;}check(b);}
static void missing(const fs::path&p){check(GetFileAttributesW(p.c_str())==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND);}
static void restore_fixed_fixture(HANDLE src,HANDLE parent){
 // Named destination is file-local constant, not an incoming delete/replace/rename path.
 struct Names{DWORD replace;HANDLE parent;DWORD bytes;WCHAR leaf[sizeof(L"Borders.aex")/sizeof(wchar_t)-1];};static_assert(offsetof(Names,leaf)==20);
 Names n{};n.parent=parent;n.bytes=sizeof(n.leaf);memcpy(n.leaf,g::registered_leaf,n.bytes);IO_STATUS_BLOCK io{};
 using Fn=NTSTATUS(NTAPI*)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,FILE_INFORMATION_CLASS);auto f=reinterpret_cast<Fn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtSetInformationFile"));
 check(f);auto status=f(src,&io,&n,ULONG(offsetof(Names,leaf)+sizeof(n.leaf)),static_cast<FILE_INFORMATION_CLASS>(10));if(status!=0)std::cerr<<"restore NTSTATUS="<<std::hex<<static_cast<unsigned long>(status)<<"\n";check(status==0&&io.Status==0);
}
int wmain(int argc,wchar_t**argv){if(argc!=3)return 64;try{
 f::unelevated();check(IsEqualGUID(g::machine_anchor(),FOLDERID_ProgramFilesX64)&&!IsEqualGUID(g::machine_anchor(),FOLDERID_ProgramFilesCommonX64));check(pi::system32_imports_flag()&&SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
 std::wstring mode=argv[1],id=argv[2];check((mode==L"prepare"||mode==L"verify")&&id.size()==32&&id.find_first_not_of(L"0123456789abcdef")==id.npos);
 // IDs name only a fixture made by this executable, directly below its own temporary build folder.
 auto stage=here()/(L"pi-w1g-fixture-"+id),pf=stage/L"Program Files",vault=stage/L"vault",backup=stage/L"backup",ticketfile=stage/L"ticket.bin";
 // Independent paths from the project contract, NOT derived from the resolver's segment list.
 const fs::path good_rel=LR"(Adobe\Common\Plug-ins\7.0\MediaCore\BorisFX\Continuum)";
 const fs::path bad_rel=LR"(Common Files\Adobe\Plug-ins\7.0\MediaCore\BorisFX\Continuum)";
 auto parent=pf/good_rel;auto file=parent/L"Borders.aex";auto obsolete=pf/bad_rel/L"Borders.aex";auto sha=pinned_digest();
 g::Profile pin{product,component,sha.c_str(),true};g::MsiWitness witness{true,true,product,component,file.native()};
 auto open=[&](uint32_t id,const g::Ticket* expected,const auto& definition,const auto& evidence){return g::resolve(root(pf),definition,evidence,id,expected,FixtureAcl{});};
 if(mode==L"prepare"){
  folder(stage);folder(pf);folder(vault);folder(backup);
  auto directories=[&](const fs::path& rel){auto p=pf;for(auto x:rel){p/=x;folder(p);}};
  directories(bad_rel);write_new(obsolete,blob,sizeof(blob)-1);auto previous_root=witness;previous_root.keypath=obsolete.native();
  phase="old Common Files tree alone must not qualify";deny([&]{open(g::borders_slot,nullptr,pin,previous_root);});
  directories(good_rel);phase="project MediaCore tree must qualify";
  write_new(file,blob,sizeof(blob)-1);write_new(backup/L"copy.bin",blob,sizeof(blob)-1);
  auto approved=open(g::borders_slot,nullptr,pin,witness);auto w=store({g::borders_slot,approved.observed()});
  write_new(ticketfile,&w,sizeof(w));std::cout<<"PASS prepare: retained, read-only registered fixture leaf; opaque physical ticket persisted\n";return 0;
 }
 phase="fresh-process admission";auto expected=recover(ticketfile);auto backup_file=control(backup/L"copy.bin",false);auto backup_stamp=f::snapshot(backup_file.h);
 phase="both roots exist, wrong registration still denied";
 auto previous_root=witness;previous_root.keypath=obsolete.native();deny([&]{open(g::borders_slot,&expected,pin,previous_root);});
 auto oldstamp=f::snapshot(control(obsolete,false).h);
 phase="selection refusals";deny([&]{open(99,&expected,pin,witness);});auto none=witness;none.installed=false;
 deny([&]{open(g::borders_slot,&expected,pin,none);});auto shared=witness;shared.exclusive_machine_client=false;deny([&]{open(g::borders_slot,&expected,pin,shared);});
 auto other=witness;other.keypath+=L".other";deny([&]{open(g::borders_slot,&expected,pin,other);});auto wrongproduct=witness;wrongproduct.product=component;
 deny([&]{open(g::borders_slot,&expected,pin,wrongproduct);});auto forbidden=pin;forbidden.individual_quarantine_supported=false;deny([&]{open(g::borders_slot,&expected,forbidden,witness);});
 auto wrong=expected;wrong.observed.parent.file[0]^=1;deny([&]{open(g::borders_slot,&wrong,pin,witness);});wrong=expected;wrong.observed.file.file[0]^=1;
 deny([&]{open(g::borders_slot,&wrong,pin,witness);});auto broken=sha;broken[0]=sha[0]=='e'?'d':'e';auto badpin=pin;badpin.sha=broken.c_str();
 deny([&]{open(g::borders_slot,&expected,badpin,witness);});
 {
  phase="same held source into actual W1f transfer";auto cap=open(expected.slot,&expected,pin,witness);auto before=f::snapshot(cap.file());
  check(g::same(cap.observed(),expected.observed)&&f::eq(before.hash,backup_stamp.hash)&&!f::eq(before.key,backup_stamp.key));
  auto dst=control(vault,true);auto clash=f::nonce();const char text[]="keep";write_new(vault/f::name(clash),text,sizeof(text)-1);
  bool retained=false;try{f::move_exact(cap.file(),dst.h,clash);}catch(f::Conflict&){retained=true;}check(retained&&f::eq(before,f::snapshot(cap.file())));
  auto opaque=f::nonce();f::move_exact(cap.file(),dst.h,opaque);missing(file);
  check(f::eq(before,f::snapshot(f::open_leaf(dst.h,opaque).h))&&f::eq(before,f::snapshot(cap.file())));
  phase="restore same accepted file";restore_fixed_fixture(cap.file(),cap.parent());phase="restored namespace";missing(vault/f::name(opaque));
  phase="restored identity";check(f::eq(before,f::snapshot(cap.file()))&&g::dos(cap.file())==file.native());
 }
 phase="reopen restored";{auto again=open(expected.slot,&expected,pin,witness);check(g::same(expected.observed,again.observed()));}
 phase="same bytes new file rejected";auto kept=parent/L"fixture-old-borders.keep";
 check(MoveFileExW(file.c_str(),kept.c_str(),0)!=FALSE);write_new(file,blob,sizeof(blob)-1); // only inside this UUID fixture
 {auto current=open(g::borders_slot,nullptr,pin,witness);check(current.observed().sha==expected.observed.sha&&!g::same(current.observed().file,expected.observed.file));}
 deny([&]{open(expected.slot,&expected,pin,witness);});
 check(f::eq(f::snapshot(backup_file.h),backup_stamp)&&f::eq(f::snapshot(control(obsolete,false).h),oldstamp));
 std::cout<<"PASS verify: fresh process; exact project MediaCore path, obsolete Common Files root rejected and untouched; unknown slot, unregistered/shared/wrong product, wrong registered file, missing leaf authorization, wrong digest and stale identities rejected; actual W1f no-replace transfer/restoration same NTFS FILE_ID; backup unchanged; identical-byte replacement rejected\n";return 0;
 }catch(...){std::cerr<<"W1g synthetic fixture refused at "<<phase<<", win32="<<GetLastError()<<"\n";return 1;}}
