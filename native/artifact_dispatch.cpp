// Narrow manual-file dispatcher. Separate build for client/broker; never dispatch registry,
// installer, directory removal or MSI. No installer is run and no trust is minted here.
#define PI_W1J_ARTIFACT_BUILD
#include "registered_session.cpp"
namespace pi::w1j{
namespace h=pi::w1h;namespace i=pi::w1i;namespace a=pi::artifact_leaf;namespace g=pi::w1g;using Id=h::Id;
enum class Kind{preview,put,back,serve};
struct Command{Kind op;h::Stamp stale{};Id q{};DWORD pid{};};
template<class T>static std::wstring fixed_hex(const T&v){static_assert(std::is_trivially_copyable_v<T>);const BYTE* p=(const BYTE*)&v;std::wstring out;out.reserve(2*sizeof(v));
 for(size_t n=0;n<sizeof(v);++n){out+=L"0123456789abcdef"[p[n]>>4];out+=L"0123456789abcdef"[p[n]&15];}return out;}
template<class T>static T parse_hex(const wchar_t*t){require(t&&wcsnlen_s(t,2*sizeof(T)+1)==2*sizeof(T));T out{};auto p=(BYTE*)&out;
 auto half=[](wchar_t c)->BYTE{if(c>=L'0'&&c<=L'9')return BYTE(c-L'0');if(c>=L'a'&&c<=L'f')return BYTE(10+c-L'a');throw Denied{};};
 for(size_t z=0;z<sizeof(T);++z)p[z]=BYTE((half(t[2*z])<<4)|half(t[2*z+1]));return out;}
static DWORD process_id(const wchar_t*s){require(s&&wcsnlen_s(s,11)>0&&wcsnlen_s(s,11)<=10&&s[0]!=L'0');uint64_t n=0;
 for(;*s;++s){require(*s>=L'0'&&*s<=L'9');n=n*10+(*s-L'0');require(n<=MAXDWORD);}return DWORD(n);}
static Command parse(int argc,const wchar_t*const* argv,bool broker){require(argv&&argc>=2&&argc<=4);
 if(broker){require(argc==4&&!wcscmp(argv[1],L"--one"));Command c{Kind::serve};c.q=parse_hex<Id>(argv[2]);require(h::nz(c.q));c.pid=process_id(argv[3]);return c;}
 if(argc==2&&!wcscmp(argv[1],L"--artifact-preview"))return{Kind::preview};
 if(argc==3&&!wcscmp(argv[1],L"--artifact-put")){Command c{Kind::put};c.stale=parse_hex<h::Stamp>(argv[2]);require(i::valid_stamp(c.stale));return c;}
 require(argc==3&&!wcscmp(argv[1],L"--artifact-restore"));Command c{Kind::back};c.q=parse_hex<Id>(argv[2]);require(h::nz(c.q));return c;}
#pragma pack(push,1)
struct Anchor{DWORD magic,version,bytes,scope;std::array<char,64> broker,client;a::Roots roots;h::Enroll vault;};
#pragma pack(pop)
static_assert(sizeof(Anchor)==316,"fixed x64 little-endian v1 deployment ABI");
constexpr DWORD magic=0x414a4950;
static bool digest_ok(const std::array<char,64>&d){return std::all_of(d.begin(),d.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');})&&
 std::any_of(d.begin(),d.end(),[](char c){return c!='0';});}
static void validate(const Anchor&e){require(e.magic==magic&&e.version==1&&e.bytes==sizeof(e)&&e.scope==a::slot&&e.vault.version==1&&
 digest_ok(e.client)&&digest_ok(e.broker)&&e.client!=e.broker);a::valid_roots(e.roots);
 std::set<Id> roles{e.roots.program_files.file,e.roots.media_core.file,e.roots.vendor.file};for(const auto&d:{e.vault.root,e.vault.backup,e.vault.quarantine,e.vault.ledger})
 require(d.volume==e.roots.program_files.volume&&h::nz(d.file)&&roles.insert(d.file).second);}
struct Anchored{Lease hold;Anchor value;};
template<class Policy>static Anchored read_anchor(Lease pf,Policy acl){require(!pf.handles.empty());auto base=pf.handles.back().h;acl(base);const auto pfid=g::identity(base,true);
 // Fixed protected sibling of Broker, never executable-adjacent, user-selected or written by client/broker.
 for(auto n:{L"Pi",L"Trust"}){auto d=relative(pf.handles.back().h,n,true);acl(d.h);require(g::identity(d.h,true).volume==pfid.volume);pf.handles.push_back(std::move(d));}
 auto f=relative(pf.handles.back().h,L"artifact-borders-v1.bin",false);acl(f.h);auto id=g::identity(f.h,false);require(id.volume==pfid.volume&&h::length(f.h)==sizeof(Anchor));h::only_data(f.h);
 Anchor record{};DWORD got=0;require(ReadFile(f.h,&record,sizeof(record),&got,nullptr)&&got==sizeof(record));validate(record);require(g::same(record.roots.program_files,pfid));
 require(!g::same(id,record.vault.ledger));pf.handles.push_back(std::move(f));return{std::move(pf),record};}
template<class Acquire,class Policy>static Lease dest(Acquire acquire,Policy acl,const a::Roots&roots,const h::Record&r){require(r.tag==h::record_tag&&r.version==h::record_version&&
 r.step==h::qDone&&r.plan.slot==a::slot&&r.plan.direction==h::Dir::put&&r.plan.owner==h::artifact_scope_key(roots)&&g::same(r.plan.original.parent,roots.vendor));
 return a::reach(acquire(),roots,true,acl);}
// The authenticated single-use session cannot be assembled from argv. It captures the OS peer and stale veto.
// Consent is called by W1h only after the actual retained file/digest/ledger have passed admission.
template<class Acquire,class Policy,class Confirm>static Id act(i::SingleSession&s,h::Vault&v,const Anchor&e,Acquire pf,Policy acl,Confirm confirm){
 validate(e);require(h::eq(e.vault,v.issued));return i::execute(s,v,[&](const g::Ticket&t){return a::admit(pf(),e.roots,&t,acl);},
 [&](const h::Record&r){return dest(pf,acl,e.roots,r);},confirm);}
static i::Status send(HANDLE pipe,const Id&route,const Command&c){require(c.op==Kind::put||c.op==Kind::back);return i::request(pipe,route,[&](const i::Hello&hi){
 return i::Request{i::wire,a::slot,c.op==Kind::put?h::Dir::put:h::Dir::back,route,hi.challenge,c.q,c.stale};});}
#ifndef PI_W1I_FIXTURE
struct Loaded{Anchored enrolled;std::string broker,client;explicit Loaded(Anchored a):enrolled(std::move(a)),
 broker(enrolled.value.broker.data(),64),client(enrolled.value.client.data(),64){}
 i::Installation installation()const{return{broker.c_str(),client.c_str(),enrolled.value.vault};}};
static Loaded load(){return Loaded(read_anchor(g::known_program_files(),ProtectedACL{}));}
static Id dispatch_broker(const Command&cmd){require(cmd.op==Kind::serve);i::desktop();auto peer=i::expected_peer();auto tr=load();
 auto images=i::installation(tr.installation());i::match_process(GetCurrentProcess(),images.broker);
 Handle medium(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,cmd.pid));require(medium.valid());i::match_process(medium.h,images.client);
 auto t=i::token(medium.h);i::peer_facts(peer,i::identity(t.h));auto pipe=i::endpoint(cmd.q,peer);i::Deadline exchange(30000);i::connect(pipe.h,exchange);
 auto session=i::SingleSession::receive(pipe.h,medium.h,peer,cmd.q,exchange);h::Vault v(h::programdata_vault(),tr.enrolled.value.vault,ProtectedACL{});
 auto ask=[&](const h::Prompt&p){i::still_connected(pipe.h,medium.h,peer);auto reply=i::exact_dialog(p);i::still_connected(pipe.h,medium.h,peer);return reply;};
 auto result=act(session,v,tr.enrolled.value,[]{return g::known_program_files();},ProtectedACL{},ask);(void)session.deliver(pipe.h);return result;}
static int dispatch_client(const Command&cmd){require(cmd.op!=Kind::serve);auto t=i::token(GetCurrentProcess());i::regular(i::identity(t.h));auto tr=load();auto installation=tr.installation();
 if(cmd.op==Kind::preview){auto images=i::installation(installation);i::match_process(GetCurrentProcess(),images.client);
 auto info=a::admit(g::known_program_files(),tr.enrolled.value.roots,nullptr,ProtectedACL{});
 wprintf(L"PI_ARTIFACT_PREVIEW_V1 %ls\n",fixed_hex(h::stamp(info.observed())).c_str());return 0;}
 // No UAC prompt for an already stale selection: broker nonetheless repeats the full check independently.
 if(cmd.op==Kind::put){auto view=a::admit(g::known_program_files(),tr.enrolled.value.roots,nullptr,ProtectedACL{});
 require(h::eq(h::stamp(view.observed()),cmd.stale));}
 auto launched=i::launch_pinned(installation);auto pipe=i::dial(launched.route,launched.process.h,i::Deadline(30000));
 auto done=send(pipe.h,launched.route,cmd);wprintf(L"PI_ARTIFACT_RECEIPT_V1 %ls\n",h::hexid(done.quarantine).c_str());return 0;}
#endif
} // namespace pi::w1j
#ifndef PI_W1I_FIXTURE
#if defined(PI_W1J_CLIENT) && defined(PI_W1J_BROKER)
#error Select only one native role
#endif
int wmain(int argc,wchar_t**argv){using namespace pi;try{
#if defined(PI_W1J_CLIENT) || defined(PI_W1J_BROKER)
 if(!system32_imports_flag()||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 78;
#ifdef PI_W1J_BROKER
 const auto cmd=w1j::parse(argc,argv,true);(void)w1j::dispatch_broker(cmd);return 0;
#else
 const auto cmd=w1j::parse(argc,argv,false);return w1j::dispatch_client(cmd);
#endif
#else
 (void)argc;(void)argv;return 78; // default build cannot dispatch; role-specific builds also require an independently provisioned anchor
#endif
 }catch(...){fputs("Pi: no confirmed receipt. Inspect the protected journal before retrying.\n",stderr);return 78;}}
#endif