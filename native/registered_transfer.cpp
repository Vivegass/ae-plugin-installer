// W1h: exactly one managed vendor slot, no path from the UI; authentic deployment,
// elevated same-account peer/transport, real MSI profile and machine QA remain unissued.
#include "registered_aex.cpp"
#ifdef PI_W1J_ARTIFACT_BUILD
#include "artifact_leaf.hpp"
#endif
#include <set>
#include <array>
#include <cwchar>
#include <functional>
#pragma comment(lib,"user32.lib")
#if defined(PI_W1H_FIXTURE) && (!defined(PI_W1G_FIXTURE)||!defined(PI_W1F_SYNTHETIC))
#error Fixture uses frozen W1g and W1f in test mode only
#endif
#if !defined(PI_W1H_FIXTURE) && (defined(PI_W1G_FIXTURE)||defined(PI_W1F_SYNTHETIC))
#error Do not import fixture policy in a production build
#endif
#ifdef PI_W1H_FIXTURE
#include "fixture_transfer.cpp"
#endif
namespace pi::w1h {
namespace g=pi::w1g;using Id=g::ID;using Dig=std::array<BYTE,32>;
static bool nz(const Id& n){return n!=Id{};}
static Id fresh(){Id n{};require(BCryptGenRandom(nullptr,n.data(),16,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0&&nz(n));return n;}
static std::wstring hexid(const Id& a){require(nz(a));std::wstring v;for(auto x:a){v+=L"0123456789abcdef"[x>>4];v+=L"0123456789abcdef"[x&15];}return v;}
template<class T>static bool eq(const T&a,const T&b){return memcmp(&a,&b,sizeof(T))==0;}
static Dig hash(const void* ptr,size_t n){require(n&&n<=8192);BCRYPT_ALG_HANDLE a{};require(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0);
 struct Close{BCRYPT_ALG_HANDLE a;~Close(){BCryptCloseAlgorithmProvider(a,0);}} close{a};Dig out{};require(BCryptHash(a,nullptr,0,(BYTE*)ptr,ULONG(n),out.data(),32)==0);return out;}
#pragma pack(push,1)
struct Enroll{DWORD version;g::Key root,quarantine,backup,ledger;};
struct Stamp{g::Key parent,file;uint64_t size;int64_t created,written;DWORD attrs;std::array<char,64> digest;};
enum class Dir:DWORD{put=1,back=2};
struct Plan{DWORD slot;Dir direction;Id nonce,quarantine;Enroll scope;Stamp original;Dig owner;uint64_t attempt;};
enum Step:DWORD{qIntent=1,qPrepared=2,qDone=3,qRefused=4,rPrepared=5,rDone=6,rRefused=7};
struct Record{DWORD tag,version;Step step;Plan plan;Stamp backup;Dig previous,sum;};
#pragma pack(pop)
#ifdef PI_SINGLE_ARTIFACT
static constexpr DWORD policy_slot=0x53414631,record_tag=0x51414631,record_version=1;
static constexpr const wchar_t* vault_name=L"SingleArtifact";
#elif defined(PI_W1J_ARTIFACT_BUILD)
static constexpr DWORD policy_slot=pi::artifact_leaf::slot,record_tag=0x4a314950,record_version=3;
static constexpr const wchar_t* vault_name=L"ArtifactVault";
static Dig artifact_scope_key(const pi::artifact_leaf::Roots&r){pi::artifact_leaf::valid_roots(r);static constexpr char label[]="PI-ARTIFACT-ONLY-v1:ProgramFilesX64/Adobe/Common/Plug-ins/7.0/MediaCore/BorisFX/Continuum/Borders.aex";
 std::array<BYTE,sizeof(label)+sizeof(r)> b{};memcpy(b.data(),label,sizeof(label));memcpy(b.data()+sizeof(label),&r,sizeof(r));return hash(b.data(),b.size());}
#else
static constexpr DWORD policy_slot=g::borders_slot,record_tag=0x48314950,record_version=2;
static constexpr const wchar_t* vault_name=L"RegisteredVault";
#endif
static Stamp stamp(const g::State&s){Stamp k{s.parent,s.file,s.size,s.created,s.written,s.attributes,{}};require(s.sha.size()==64);memcpy(k.digest.data(),s.sha.data(),64);return k;}
static bool physical_equal(const Stamp&a,const Stamp&b){return eq(a.file,b.file)&&a.size==b.size&&a.created==b.created&&a.written==b.written&&a.attrs==b.attrs&&a.digest==b.digest;}
static bool backup_equal(const Stamp&a,const Stamp&b){return a.size==b.size&&a.digest==b.digest&&!eq(a.file,b.file);}
static void seek(HANDLE f,LONGLONG pos){LARGE_INTEGER p{};p.QuadPart=pos;require(SetFilePointerEx(f,p,nullptr,FILE_BEGIN));}
static uint64_t length(HANDLE f){LARGE_INTEGER n{};require(GetFileSizeEx(f,&n)&&n.QuadPart>=0);return uint64_t(n.QuadPart);}
enum class Node{qdir,bdir,journal,qfile,copy,leaf};
static std::wstring leaf(Node kind,const Id& n={}){
 switch(kind){case Node::qdir:return L"quarantine";case Node::bdir:return L"backup";case Node::journal:
#ifdef PI_SINGLE_ARTIFACT
 return L"operations.bin";
#else
 return L"slot-borders.journal";
#endif
 case Node::qfile:
#ifdef PI_PANEL
 return hexid(n)+L".cep";
#else
 return hexid(n)+L".aex";
#endif
 case Node::copy:return hexid(n)+L".bak";case Node::leaf:return g::registered_leaf;}throw Denied{};}
static bool isdir(Node n){return n==Node::qdir||n==Node::bdir;}
enum class Open{metadata,read_only,add_directory,movable,journal,create_copy};
static NTSTATUS native_open(HANDLE parent,Node kind,const Id& id,Open mode,HANDLE& out){
 auto s=leaf(kind,id);UNICODE_STRING u{};u.Length=u.MaximumLength=USHORT(s.size()*sizeof(wchar_t));u.Buffer=s.data();
 OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&u,0,parent,nullptr);IO_STATUS_BLOCK io{};out=nullptr;
 auto f=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(f);
 DWORD access=READ_CONTROL|FILE_READ_ATTRIBUTES|SYNCHRONIZE;DWORD share=FILE_SHARE_READ;bool dir=isdir(kind);
#ifdef PI_PANEL
 if(kind==Node::qfile||kind==Node::leaf){
  dir=true;access|=FILE_LIST_DIRECTORY;
  if(mode==Open::movable)access|=DELETE|FILE_WRITE_ATTRIBUTES;else share|=FILE_SHARE_DELETE;
 }else
 if(dir && mode==Open::add_directory){access|=(kind==Node::qdir?FILE_ADD_SUBDIRECTORY:FILE_ADD_FILE)|FILE_LIST_DIRECTORY;share|=FILE_SHARE_WRITE;}
 else
#endif
 if(dir){require(mode==Open::add_directory||mode==Open::metadata);access|=FILE_LIST_DIRECTORY|(mode==Open::add_directory?FILE_ADD_FILE:0);share|=FILE_SHARE_WRITE;}
 else{if(mode!=Open::metadata)access|=FILE_READ_DATA;if(mode==Open::journal||mode==Open::create_copy)access|=FILE_WRITE_DATA;
 if(mode==Open::movable)access|=DELETE|FILE_WRITE_ATTRIBUTES;if(mode==Open::metadata)share|=FILE_SHARE_WRITE|FILE_SHARE_DELETE;else if(mode==Open::read_only)share|=FILE_SHARE_DELETE;}
 const bool create=mode==Open::create_copy;require(!create||kind==Node::copy);require(mode!=Open::journal||kind==Node::journal);
 auto r=f(&out,access,&oa,&io,nullptr,FILE_ATTRIBUTE_NORMAL,share,create?FILE_CREATE:FILE_OPEN,
  FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|(dir?FILE_DIRECTORY_FILE:FILE_NON_DIRECTORY_FILE)|((create||mode==Open::journal)?FILE_WRITE_THROUGH:0),nullptr,0);
 if(r==0)require(out&&(!create||io.Information==2));return r;
}
static Handle opened(HANDLE parent,Node kind,const Id&id,Open action){HANDLE raw{};auto st=native_open(parent,kind,id,action,raw);require(st==0&&raw);return Handle(raw);}
static bool absent(HANDLE parent,Node kind,const Id&id){HANDLE raw{};auto st=native_open(parent,kind,id,Open::metadata,raw);if(st==0){Handle h(raw);return false;}
 require(ULONG(st)==0xc0000034);return true;} // NAME_NOT_FOUND only; no other error is evidence of absence.
static void only_data(HANDLE h){alignas(FILE_STREAM_INFO) BYTE buf[512]{};require(GetFileInformationByHandleEx(h,FileStreamInfo,buf,sizeof(buf)));
 auto p=(FILE_STREAM_INFO*)buf;constexpr wchar_t base[]=L"::$DATA";require(!p->NextEntryOffset&&p->StreamNameLength==sizeof(base)-2&&!memcmp(p->StreamName,base,sizeof(base)-2));}
struct Vault{
 Lease root;Handle q,b,j;Enroll issued;std::function<void(HANDLE)> verify_acl;
 template<class Policy> Vault(Lease r,const Enroll&e,Policy check):root(std::move(r)),issued(e),verify_acl(check){
 require(!root.handles.empty());auto base=root.handles.back().h;check(base);q=opened(base,Node::qdir,{},Open::add_directory);b=opened(base,Node::bdir,{},Open::add_directory);
 j=opened(base,Node::journal,{},Open::journal);check(q.h);check(b.h);check(j.h);guard();}
 void guard()const{auto base=root.handles.back().h;verify_acl(base);verify_acl(q.h);verify_acl(b.h);verify_acl(j.h);Enroll actual{1,g::identity(base,true),g::identity(q.h,true),g::identity(b.h,true),g::identity(j.h,false)};
 require(eq(actual,issued)&&issued.root.volume==issued.quarantine.volume&&issued.quarantine.volume==issued.backup.volume&&issued.backup.volume==issued.ledger.volume);
 require(std::set<Id>{issued.root.file,issued.quarantine.file,issued.backup.file,issued.ledger.file}.size()==4);only_data(j.h);
 auto anchored=opened(base,Node::journal,{},Open::metadata);require(g::same(g::identity(anchored.h,false),issued.ledger));only_data(anchored.h);}
};
// Existing, independently provisioned vault only. Fixed machine location; no automatic
// installation, ACL changes or "trust whatever IDs this directory reports" enrollment.
#if !defined(PI_W1H_FIXTURE)
static Lease programdata_vault(){PWSTR raw=nullptr;auto hr=SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DONT_VERIFY,nullptr,&raw);
 struct Free{PWSTR p;~Free(){CoTaskMemFree(p);}} close{raw};require(SUCCEEDED(hr)&&raw);std::wstring p=raw;
 require(p.size()>3&&p[0]>=L'A'&&p[0]<=L'Z'&&p[1]==L':'&&p[2]==L'\\'&&p.find(L':',2)==p.npos);
 auto drive=p.substr(0,3);wchar_t vg[MAX_PATH]{};require(GetDriveTypeW(drive.c_str())==DRIVE_FIXED&&GetVolumeNameForVolumeMountPointW(drive.c_str(),vg,MAX_PATH));
 Handle v(CreateFileW(vg,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
 FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));require(v.valid());auto vk=g::identity(v.h,true);ProtectedACL::ancestor(v.h);
 Lease l;l.handles.push_back(std::move(v));for(size_t i=3;i<p.size();){auto e=p.find(L'\\',i);auto x=relative(l.handles.back().h,p.substr(i,e==p.npos?e:e-i),true);
 ProtectedACL::ancestor(x.h);require(g::identity(x.h,true).volume==vk.volume);l.handles.push_back(std::move(x));if(e==p.npos)break;i=e+1;}
 require(g::dos(l.handles.back().h)==p);for(auto n:{L"PiPluginInstaller",vault_name}){auto x=relative(l.handles.back().h,n,true);ProtectedACL{}(x.h);l.handles.push_back(std::move(x));}return l;}
#endif
// Normal rows leave two untouched slots for a separately authorized recovery protocol.
// An active item reserves BOTH restore rows before put, regardless of refusals.
static constexpr size_t hard_rows=128,normal_rows=hard_rows-2,put_steps=3,restore_steps=2;
static constexpr bool can_start_put(size_t n){return n<=normal_rows-put_steps-restore_steps;}
struct Ledger{std::set<Id> used;bool busy=false,has=false,retry=false;Record pending{},active{},refusal{};Dig tail{};size_t rows=0;};
static void apply(Ledger& l,const Record&r,const Enroll&e){
 require(l.rows<hard_rows&&!l.retry&&r.tag==record_tag&&r.version==record_version&&r.previous==l.tail&&r.sum==hash(&r,offsetof(Record,sum))&&eq(r.plan.scope,e)&&
 r.plan.slot==policy_slot&&nz(r.plan.nonce)&&nz(r.plan.quarantine)&&r.plan.original.file.volume==e.root.volume&&r.plan.original.parent.volume==e.root.volume);
 const auto step=r.step;const auto& p=r.plan;
 if(step==qIntent){require(can_start_put(l.rows)&&p.attempt==0&&p.owner!=Dig{}&&!l.busy&&!l.has&&p.direction==Dir::put&&p.nonce==p.quarantine&&l.used.insert(p.nonce).second&&eq(r.backup,Stamp{}));l.busy=true;l.pending=r;}
 else if(step==qPrepared){require(l.busy&&l.pending.step==qIntent&&eq(l.pending.plan,p)&&backup_equal(p.original,r.backup)&&eq(r.backup.parent,e.backup));l.pending=r;}
 else if(step==qDone||step==qRefused){require(l.busy&&l.pending.step==qPrepared&&eq(l.pending.plan,p)&&eq(l.pending.backup,r.backup));l.busy=false;l.has=step==qDone;if(l.has)l.active=r;}
 else if(step==rPrepared||step==rRefused){require(l.rows<=normal_rows-restore_steps&&!l.busy&&l.has&&p.direction==Dir::back&&p.nonce!=p.quarantine&&p.attempt&&l.used.insert(p.nonce).second&&
 p.quarantine==l.active.plan.quarantine&&eq(p.original,l.active.plan.original)&&p.owner==l.active.plan.owner&&eq(r.backup,l.active.backup));
 if(step==rPrepared){l.busy=true;l.pending=r;}else{l.retry=true;l.refusal=r;}}
 else if(step==rDone){require(l.busy&&l.has&&l.pending.step==rPrepared&&eq(l.pending.plan,p)&&eq(l.pending.backup,r.backup));l.busy=false;l.has=false;}
 else throw Denied{};l.tail=r.sum;++l.rows;
}
static Ledger read_prefix(const Vault&v,size_t rows){require(rows<=hard_rows);seek(v.j.h,0);Ledger l;
 for(size_t i=0;i<rows;++i){Record r{};DWORD got=0;require(ReadFile(v.j.h,&r,sizeof(r),&got,nullptr)&&got==sizeof(r));apply(l,r,v.issued);}return l;}
static Ledger load(const Vault&v){v.guard();auto n=length(v.j.h);require(n%sizeof(Record)==0&&n<=hard_rows*sizeof(Record));return read_prefix(v,size_t(n/sizeof(Record)));}
static uint64_t next_attempt(const Ledger&l){if(!l.retry)return 1;require(l.refusal.plan.attempt!=UINT64_MAX);return l.refusal.plan.attempt+1;}
static void append(Vault&v,const Plan&p,Step s,const Stamp&copy){auto full=load(v);auto l=full;bool overwrite=false;
 if(s==rPrepared){require(p.attempt==next_attempt(full)&&!full.used.count(p.nonce));overwrite=full.retry;}
 else if(s==rRefused){
  // Only definite no-replace rejection with unchanged source/backup can reach here.
  require(full.busy&&full.has&&!full.retry&&full.pending.step==rPrepared&&eq(full.pending.plan,p)&&eq(full.pending.backup,copy));overwrite=true;
 }
 // Only this one terminal, receipt-bound attempt slot is replaceable; never touch any
 // completed row or truncate. A torn slot fails chain/checksum verification: no retry.
 if(overwrite){require(full.rows&&((full.retry&&s==rPrepared)||(full.busy&&s==rRefused)));
  l=read_prefix(v,full.rows-1);require(!l.busy&&l.has&&!l.retry&&eq(l.active,full.active));}
 size_t offset=l.rows;require(offset<normal_rows);
 Record r{record_tag,record_version,s,p,copy,l.tail,{}};r.sum=hash(&r,offsetof(Record,sum));apply(l,r,v.issued);
 seek(v.j.h,LONGLONG(offset*sizeof(r)));DWORD w=0;require(WriteFile(v.j.h,&r,sizeof(r),&w,nullptr)&&w==sizeof(r)&&FlushFileBuffers(v.j.h));
 auto durable=load(v);require(durable.rows==l.rows&&durable.tail==l.tail);}
struct Prompt{Plan plan;Dig key;std::wstring path,impact;};
struct Reply{bool yes;Id nonce;Dig key;};
template<class Confirm>static void authorize(const Plan&p,HANDLE vendor,Confirm ask){auto actual=g::dos(vendor)+L"\\"+g::registered_leaf;
 const wchar_t* impact=p.direction==Dir::put?L"Карантин одного эффекта. Старые проекты могут не найти его в After Effects и Premiere. Другие эффекты пакета не удаляются.":
 L"Вернуть один эффект в его исходный каталог. Существующий файл не будет заменён.";
 Prompt prompt{p,hash(&p,sizeof(p)),actual,impact};auto started=GetTickCount64();auto r=ask(prompt);
 require(r.yes&&r.nonce==p.nonce&&r.key==prompt.key&&GetTickCount64()-started<=120000);}
#if !defined(PI_W1H_FIXTURE)
// Standalone decision UI only. It must ultimately live in the authenticated interactive
// principal flow, not on a service desktop; this branch is compiled but not invoked.
static Reply native_dialog(const Prompt&p){const wchar_t* action=p.plan.direction==Dir::put?L"Поместить в карантин?":L"Восстановить плагин?";
 auto text=std::wstring(action)+L"\n\n"+p.path+L"\n\n"+p.impact+L"\n\nКод операции: "+hexid(p.plan.nonce);
 int choice=MessageBoxW(nullptr,text.c_str(),L"Pi: подтверждение операции с плагином",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING);
 return{choice==IDYES,p.plan.nonce,p.key};}
#endif



static Dig owner_key(const g::Profile& p){g::profile(p);std::string evidence="PI-W1G-BORDERS-MACHINE-KEYPATH-v1|";
 for(auto label:{p.product,p.component}){for(auto c:std::wstring(label)){require(c>0&&c<128);evidence.push_back(char(c));}evidence.push_back('|');}
 evidence+=p.sha;return hash(evidence.data(),evidence.size());}
static void distinct(const Plan&p,HANDLE vendor,const Enroll&e){
 require(eq(p.scope,e)&&p.original.file.volume==e.root.volume&&p.original.parent.volume==e.root.volume&&eq(g::identity(vendor,true),p.original.parent)&&
  std::set<Id>{e.root.file,e.quarantine.file,e.backup.file,e.ledger.file,p.original.file.file,p.original.parent.file}.size()==6);}
static Stamp materialize_backup(Vault&v,const Plan&p,HANDLE selected){
#ifdef PI_PANEL
 auto bytes=g::panel_bytes(selected);
 {auto dest=opened(v.b.h,Node::copy,p.quarantine,Open::create_copy);
  v.verify_acl(dest.h);g::identity(dest.h,false);only_data(dest.h);
  DWORD n{};require(WriteFile(dest.h,bytes.data(),DWORD(bytes.size()),&n,nullptr)&&n==bytes.size()&&FlushFileBuffers(dest.h));}
#else
 {auto dest=opened(v.b.h,Node::copy,p.quarantine,Open::create_copy);v.verify_acl(dest.h);g::identity(dest.h,false);only_data(dest.h);seek(selected,0);std::array<BYTE,65536> buf{};uint64_t total=0;DWORD got=0,w=0;
  do{require(ReadFile(selected,buf.data(),DWORD(buf.size()),&got,nullptr));if(got){total+=got;require(total<=p.original.size&&WriteFile(dest.h,buf.data(),got,&w,nullptr)&&w==got);}}while(got);
  require(total==p.original.size&&FlushFileBuffers(dest.h));}
#endif
 auto independent=opened(v.b.h,Node::copy,p.quarantine,Open::read_only);v.verify_acl(independent.h);auto observed=stamp(g::read(v.b.h,independent.h));require(backup_equal(p.original,observed));return observed;
}
struct Collision{};
static void no_replace(HANDLE source,HANDLE destination,Node kind,const Id& id){
 require(kind==Node::qfile||kind==Node::leaf);
#ifdef PI_W1H_FIXTURE
 if(kind==Node::qfile){try{pi::w1f::move_exact(source,destination,id);}catch(const pi::w1f::Conflict&){throw Collision{};}return;}
#endif
 // Same frozen W1f class-10 ABI; no replacement, no arbitrary names, no path retry.
 // Native production transfer is not exposed by this build.
 struct Rename{DWORD flags;HANDLE parent;DWORD bytes;WCHAR label[96];};static_assert(offsetof(Rename,label)==20);
 auto fixed=leaf(kind,id);Rename r{};require(fixed.size()<=std::size(r.label));r.parent=destination;r.bytes=DWORD(fixed.size()*sizeof(wchar_t));memcpy(r.label,fixed.data(),r.bytes);
 IO_STATUS_BLOCK io{};using Fn=NTSTATUS(NTAPI*)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,FILE_INFORMATION_CLASS);auto f=reinterpret_cast<Fn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtSetInformationFile"));
 require(f);auto st=f(source,&io,&r,ULONG(offsetof(Rename,label)+r.bytes),static_cast<FILE_INFORMATION_CLASS>(10));
 if(ULONG(st)==0xc0000035||ULONG(st)==0xc0000043)throw Collision{};require(st==0&&io.Status==0);
}
#ifdef PI_W1J_ARTIFACT_BUILD
using TransferCapability=pi::artifact_leaf::Capability;
static Dig transfer_basis(const TransferCapability&c){return artifact_scope_key(c.scope());}
#else
using TransferCapability=g::Capability;
static Dig transfer_basis(const TransferCapability&c){return owner_key(c.admitted_profile());}
#endif
template<class Confirm>static Id quarantine(Vault&v,TransferCapability&cap,Confirm ask){
 auto l=load(v);require(cap.movable()&&!l.busy&&!l.has&&can_start_put(l.rows));auto id=fresh();auto observed=stamp(g::read(cap.parent(),cap.file()));
 require(eq(observed,stamp(cap.observed())));Plan p{policy_slot,Dir::put,id,id,v.issued,observed,transfer_basis(cap),0};distinct(p,cap.parent(),v.issued);
 authorize(p,cap.parent(),ask);require(eq(stamp(g::read(cap.parent(),cap.file())),observed));append(v,p,qIntent,{});
 auto copy=materialize_backup(v,p,cap.file());auto backup=opened(v.b.h,Node::copy,id,Open::read_only);v.verify_acl(backup.h);require(eq(stamp(g::read(v.b.h,backup.h)),copy));
 require(eq(stamp(g::read(cap.parent(),cap.file())),observed));append(v,p,qPrepared,copy);
 try{no_replace(cap.file(),v.q.h,Node::qfile,id);}catch(const Collision&){append(v,p,qRefused,copy);throw;}
 auto independent=opened(v.q.h,Node::qfile,id,Open::read_only);v.verify_acl(independent.h);require(absent(cap.parent(),Node::leaf,{})&&
  physical_equal(stamp(g::read(v.q.h,independent.h)),p.original)&&physical_equal(stamp(g::read(v.q.h,cap.file())),p.original));
 append(v,p,qDone,copy);return id;
}
// Destination can be re-admitted when the original file is absent. Its specific fixed
// registered path and physical parent must still match. No cached UI path is opened.
template<class Acl>static Lease restore_parent(Lease pf,const g::Profile&profile,const g::MsiWitness&reg,const Record&receipt,Acl acl){
 g::profile(profile);require(receipt.step==qDone&&receipt.plan.slot==g::borders_slot&&receipt.plan.direction==Dir::put&&receipt.plan.owner==owner_key(profile)&&
 std::string(receipt.plan.original.digest.data(),64)==profile.sha&&reg.installed&&reg.exclusive_machine_client&&reg.product==profile.product&&reg.component==profile.component&&
 !pf.handles.empty());auto vk=g::identity(pf.handles.back().h,true);
 for(size_t i=0;i<sizeof(g::segments)/sizeof(g::segments[0]);i++){bool last=i+1==sizeof(g::segments)/sizeof(g::segments[0]);
 auto h=last?g::transfer_parent(pf.handles.back().h):relative(pf.handles.back().h,g::segments[i],true);
 require(g::identity(h.h,true).volume==vk.volume);acl(h.h);pf.handles.push_back(std::move(h));}
 auto d=pf.handles.back().h;require(eq(g::identity(d,true),receipt.plan.original.parent)&&reg.keypath==g::dos(d)+L"\\"+g::registered_leaf);return pf;
}
#ifdef PI_W1H_FIXTURE
// Compile-time test-only scheduling point; no production caller supplies an action.
static std::function<void()> fixture_after_rprepared;
#endif
template<class Reacquire,class Confirm>static void restore(Vault&v,const Id&q,Reacquire acquire,Confirm ask){
 auto l=load(v);require(!l.busy&&l.has&&(l.retry?l.rows-1:l.rows)<=normal_rows-restore_steps&&l.active.plan.quarantine==q);auto active=l.active;auto checked=acquire(active);auto dest=checked.handles.back().h;
 Plan p{policy_slot,Dir::back,fresh(),q,v.issued,active.plan.original,active.plan.owner,next_attempt(l)};distinct(p,dest,v.issued);
 auto src=opened(v.q.h,Node::qfile,q,Open::movable);auto baseline=opened(v.b.h,Node::copy,q,Open::read_only);v.verify_acl(src.h);v.verify_acl(baseline.h);
 require(physical_equal(stamp(g::read(v.q.h,src.h)),p.original)&&eq(stamp(g::read(v.b.h,baseline.h)),active.backup)&&backup_equal(p.original,active.backup));
 if(!absent(dest,Node::leaf,{}))throw Collision{};
 authorize(p,dest,ask);if(!absent(dest,Node::leaf,{}))throw Collision{};
#ifdef PI_PANEL
 require(physical_equal(stamp(g::read(v.q.h,src.h)),p.original));
#endif
 append(v,p,rPrepared,active.backup);
#ifdef PI_W1H_FIXTURE
 if(fixture_after_rprepared)fixture_after_rprepared();
#endif
 try{no_replace(src.h,dest,Node::leaf,q);}catch(const Collision&){
  // A definite no-replace result alone is not enough to mark the attempt retryable.
  auto stayed=opened(v.q.h,Node::qfile,q,Open::read_only);v.verify_acl(stayed.h);
  require(physical_equal(stamp(g::read(v.q.h,stayed.h)),p.original)&&physical_equal(stamp(g::read(v.q.h,src.h)),p.original)&&
   eq(stamp(g::read(v.b.h,baseline.h)),active.backup));
  append(v,p,rRefused,active.backup);throw;}
 // NTFS name tunneling may inherit the creation time of a removed collision.
 // Only repair that field on the retained original, never on a path lookup.
 auto restored=stamp(g::read(dest,src.h));
 if(restored.created!=p.original.created){
  restored.created=p.original.created;
  require(eq(restored,p.original)&&p.original.created>0);
  FILE_BASIC_INFO info{};info.CreationTime.QuadPart=p.original.created;
  require(SetFileInformationByHandle(src.h,FileBasicInfo,&info,sizeof(info))!=FALSE);
 }
 auto readback=opened(dest,Node::leaf,{},Open::read_only);v.verify_acl(readback.h);require(absent(v.q.h,Node::qfile,q)&&eq(stamp(g::read(dest,readback.h)),p.original)&&
 eq(stamp(g::read(dest,src.h)),p.original)&&eq(stamp(g::read(v.b.h,baseline.h)),active.backup));
 append(v,p,rDone,active.backup);
}
#if !defined(PI_W1H_FIXTURE) && !defined(PI_W1J_ARTIFACT_BUILD)
// Build-time type-check the future integration but do not expose a path/handle/command
// entry or machine writer. No privileged action until independent installation and
// native same-user consent/transport have actually been implemented and verified.
static void typecheck_only(const Enroll& enrollment,const g::Ticket& ticket,const Id& q,bool is_restore){
 constexpr bool machine_authority_provisioned=false;require(machine_authority_provisioned);
 Vault vault(programdata_vault(),enrollment,ProtectedACL{});if(!is_restore){auto cap=g::reacquire_registered(ticket);(void)quarantine(vault,cap,native_dialog);return;}
 restore(vault,q,[](const Record& r){auto profile=g::trusted_profile(g::borders_slot);require(profile);return restore_parent(g::known_program_files(),*profile,g::msi_witness(*profile),r,ProtectedACL{});},native_dialog);
}
#endif
} // namespace pi::w1h
