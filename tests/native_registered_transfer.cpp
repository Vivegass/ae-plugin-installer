// Three+ independent, non-elevated Windows process invocations. No real service or UAC.
#define PI_NATIVE_EMBED_FOR_TEST
#define PI_W1G_FIXTURE
#define PI_W1F_SYNTHETIC
#define PI_W1H_FIXTURE
#include "../native/registered_transfer.cpp"
#include <filesystem>
#include <iostream>
namespace fs=std::filesystem;namespace h=pi::w1h;namespace g=pi::w1g;namespace f=pi::w1f;
// Static regression checks: no generic capability minting or separate owner supplied to transfer.
static_assert(!std::is_constructible_v<g::Capability,pi::Lease,pi::Handle,g::State>);
static_assert(!std::is_constructible_v<g::Capability,pi::Lease,pi::Handle,g::State,const g::MsiWitness&,bool>);
static_assert(!h::can_start_put(125) && h::can_start_put(120), "reserve the complete cycle, including recovery slack");
struct AskSignature{h::Reply operator()(const h::Prompt&)const;};
template<class T,class=void>struct accepts_split_owner:std::false_type{};
template<class T>struct accepts_split_owner<T,std::void_t<decltype(h::quarantine(std::declval<h::Vault&>(),std::declval<T&>(),
 std::declval<const g::Profile&>(),std::declval<AskSignature>()))>>:std::true_type{};
static_assert(!accepts_split_owner<g::Capability>::value,"a caller cannot supply a different same-digest MSI owner");
static const char* phase="initial";static void check(bool b){if(!b)throw 1;}
struct LocalAcl {void operator()(HANDLE)const{}};
static fs::path here(){wchar_t out[32768]{};auto n=GetModuleFileNameW(nullptr,out,32768);check(n&&n<32768);return fs::path(out).parent_path();}
static fs::path mk(const fs::path&p){check(CreateDirectoryW(p.c_str(),nullptr));return p;}
static void newfile(const fs::path&p,const void* ptr,DWORD n){pi::Handle file(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
 FILE_ATTRIBUTE_NORMAL,nullptr));check(file.valid());DWORD w=0;check(WriteFile(file.h,ptr,n,&w,nullptr)&&w==n&&FlushFileBuffers(file.h));}
static pi::Handle ctl(const fs::path&p,bool d=false){pi::Handle x(CreateFileW(p.c_str(),d?(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|SYNCHRONIZE):
 (FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE),FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
 FILE_FLAG_OPEN_REPARSE_POINT|(d?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr));check(x.valid());return x;}
static pi::Lease root(const fs::path&p){pi::Lease l;l.handles.push_back(pi::open_fixture_root(p.c_str()));check(l.handles.back().valid());return l;}
template<class T>static T saved(const fs::path&p){auto f=ctl(p);check(h::length(f.h)==sizeof(T));T out{};DWORD got=0;check(ReadFile(f.h,&out,sizeof(T),&got,nullptr)&&got==sizeof(T));return out;}
template<class X,class Callback>static void reject(Callback fn){bool b=false;try{fn();}catch(const X&){b=true;}check(b);}
static g::State from(const h::Stamp&s){return{s.parent,s.file,s.size,s.created,s.written,s.attrs,std::string(s.digest.data(),s.digest.size())};}
static constexpr char bytes[]="W1h harmless synthetic third-party contents";
static const std::string digest(){auto d=f::hash((const BYTE*)bytes,sizeof(bytes)-1);std::string s;for(auto b:d){s+="0123456789abcdef"[b>>4];s+="0123456789abcdef"[b&15];}return s;}
static bool filesame(const fs::path&p,const char* data){auto x=ctl(p);auto n=strlen(data);if(h::length(x.h)!=n)return false;std::vector<char> v(n);DWORD got=0;
 return ReadFile(x.h,v.data(),DWORD(n),&got,nullptr)&&got==n&&!memcmp(v.data(),data,n);}
int wmain(int argc,wchar_t**argv){if(argc!=3)return 64;try{
 f::unelevated();check(pi::system32_imports_flag()&&SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
 std::wstring mode=argv[1],id=argv[2];check((mode==L"prepare"||mode==L"put"||mode==L"restore"||mode==L"replay"||mode==L"collision"||mode==L"foreign"||mode==L"tampered"||mode==L"pending"||mode==L"pending-reopen"||mode==L"owner"||mode==L"fill"||mode==L"pressure"||mode==L"finish"||mode==L"full"||mode==L"rinterrupted"||mode==L"rcheck")&&
 id.size()==32&&id.find_first_not_of(L"0123456789abcdef")==id.npos);
 auto stage=here()/(L"pi-w1h-"+id),pf=stage/L"Program Files",data=stage/L"ProgramData",vroot=data/L"PiPluginInstaller"/L"RegisteredVault";
 const fs::path vendor_rel=LR"(Adobe\Common\Plug-ins\7.0\MediaCore\BorisFX\Continuum)";auto vendor=pf/vendor_rel,file=vendor/L"Borders.aex",enroll=stage/L"minted-fixture-enrollment.bin",ticket=stage/L"original-fixture-ticket.bin";
 auto sha=digest();g::Profile profile{L"{11111111-1111-4111-8111-111111111111}",L"{22222222-2222-4222-8222-222222222222}",sha.c_str(),true};
 g::MsiWitness evidence{true,true,profile.product,profile.component,file.native()};
 auto admit=[&](const g::Ticket* expected){return g::resolve(root(pf),profile,evidence,g::borders_slot,expected,LocalAcl{});};
 auto acquire=[&](const h::Record&r){return h::restore_parent(root(pf),profile,evidence,r,LocalAcl{});};
 auto answer=[&](const h::Prompt&p){
  check(p.plan.slot==g::borders_slot&&p.path==file.native()&&h::nz(p.plan.nonce)&&!p.impact.empty()&&p.key==h::hash(&p.plan,sizeof(p.plan)));
  return h::Reply{true,p.plan.nonce,p.key};};
 if(mode==L"prepare"){
  phase="mint synthetic layout";mk(stage);mk(pf);mk(data);mk(data/L"PiPluginInstaller");mk(vroot);mk(vroot/L"backup");mk(vroot/L"quarantine");
  auto jfile=vroot/L"slot-borders.journal";const char temp=0;newfile(jfile,&temp,0);auto parent=pf;for(auto x:vendor_rel){parent/=x;mk(parent);}newfile(file,bytes,sizeof(bytes)-1);
  h::Enroll issued{1,g::identity(ctl(vroot,true).h,true),g::identity(ctl(vroot/L"quarantine",true).h,true),g::identity(ctl(vroot/L"backup",true).h,true),g::identity(ctl(jfile).h,false)};
  newfile(enroll,&issued,sizeof(issued));auto cap=admit(nullptr);auto s=h::stamp(cap.observed());newfile(ticket,&s,sizeof(s));
  std::cout<<"PASS prepare: artificial registration and externally held fixture enrollment; no system paths.\n";return 0;
 }
 auto trusted=saved<h::Enroll>(enroll);auto original=saved<h::Stamp>(ticket);
 phase="authenticate fixed vault";if(mode==L"foreign"){auto unknown=trusted;unknown.root.file[0]^=1;reject<pi::Denied>([&]{h::Vault v(root(vroot),unknown,LocalAcl{});});
 check(h::length(ctl(vroot/L"slot-borders.journal").h)==0&&filesame(file,bytes));std::cout<<"PASS false vault binding refused before journal I/O\n";return 0;}
 h::Vault v(root(vroot),trusted,LocalAcl{});
 if(mode==L"owner"){
  phase="issuer copy, same-content different MSI owner";std::wstring actual=profile.product,component=profile.component;std::string hash=sha;
  g::Profile local{actual.c_str(),component.c_str(),hash.c_str(),true};g::MsiWitness yes=evidence;
  g::Ticket t{g::borders_slot,from(original)};auto cap=g::resolve(root(pf),local,yes,g::borders_slot,&t,LocalAcl{});
  auto expected=h::owner_key(local);actual[1]=L'3';component[1]=L'4';yes.product=actual;yes.component=component;auto other=local;
  check(expected!=h::owner_key(other)&&h::owner_key(cap.admitted_profile())==expected);
  reject<pi::Denied>([&]{(void)g::resolve(root(pf),other,evidence,g::borders_slot,&t,LocalAcl{});});
  auto q=h::quarantine(v,cap,answer);check(h::load(v).active.plan.owner==expected);
  reject<pi::Denied>([&]{h::restore(v,q,[&](const h::Record&r){return h::restore_parent(root(pf),other,yes,r,LocalAcl{});},answer);});
  check(h::load(v).rows==3);std::cout<<"PASS issuer owns a deep copy; equal bytes and different owner cannot rebind the receipt.\n";return 0;
 }
 if(mode==L"fill"||mode==L"pressure"||mode==L"finish"||mode==L"full"){
  g::Ticket t{g::borders_slot,from(original)};
  auto put=[&]{auto c=admit(&t);return h::quarantine(v,c,answer);};
  if(mode==L"fill"){phase="24 complete cycles and one near-limit put";for(size_t i=0;i<24;i++){auto q=put();h::restore(v,q,acquire,answer);}
   check(h::load(v).rows==120);auto q=put();auto l=h::load(v);check(l.has&&!l.busy&&l.rows==123&&l.active.plan.quarantine==q);
   std::cout<<"PASS 24 complete cycles then safely admitted 25th put (123 rows; active).\n";return 0;}
  if(mode==L"pressure"){
   phase="occupied target costs zero rows";auto l=h::load(v);check(l.has&&l.rows==123);auto q=l.active.plan.quarantine;
   constexpr char occupied[]="fixture owner of original name";const size_t preflight=40,races=6;bool asked=false;newfile(file,occupied,sizeof(occupied)-1);
   for(size_t i=0;i<preflight;i++)reject<h::Collision>([&]{h::restore(v,q,acquire,[&](const h::Prompt&p){asked=true;return answer(p);});});
   check(!asked&&h::load(v).rows==123&&filesame(file,occupied));
   auto park=[&](size_t n){auto out=stage/(L"fixture-conflict-"+std::to_wstring(n));check(MoveFileExW(file.c_str(),out.c_str(),0)&&filesame(out,occupied));};park(0);
   phase="collisions after durable prepare consume only a fixed retry slot";h::Reply old{};
   for(size_t i=1;i<=races;i++){h::fixture_after_rprepared=[&]{newfile(file,occupied,sizeof(occupied)-1);};
    reject<h::Collision>([&]{h::restore(v,q,acquire,[&](const h::Prompt&p){check(p.plan.attempt==i);old=answer(p);return old;});});h::fixture_after_rprepared={};
    auto next=h::load(v);check(next.has&&!next.busy&&next.retry&&next.rows==124&&next.refusal.plan.attempt==i&&filesame(file,occupied));park(i);
    reject<pi::Denied>([&]{h::restore(v,q,acquire,[&](const h::Prompt&){return old;});});check(h::load(v).rows==124);
   }check(filesame(vroot/L"quarantine"/h::leaf(h::Node::qfile,q),bytes));
   std::cout<<"PASS 40 occupied preflights + 6 post-PREPARED no-replace conflicts; only 1 reusable slot; stale grants denied.\n";return 0;}
  if(mode==L"finish"){phase="cross-process restore at cap";auto l=h::load(v);check(l.has&&l.retry&&l.rows==124);
   h::restore(v,l.active.plan.quarantine,acquire,[&](const h::Prompt&p){check(p.plan.attempt==7);return answer(p);});
   auto done=h::load(v);auto c=admit(nullptr);check(!done.has&&!done.busy&&done.rows==125&&h::eq(h::stamp(c.observed()),original));
   std::cout<<"PASS fresh process restored the very same FILE_ID + bytes with two normal rows, leaving recovery slack.\n";return 0;}
  phase="reject next put without moving or journaling";auto c=admit(&t);bool asked=false;reject<pi::Denied>([&]{(void)h::quarantine(v,c,[&](const h::Prompt&p){asked=true;return answer(p);});});
  auto now=h::load(v);check(!asked&&!now.has&&!now.busy&&now.rows==125&&h::eq(h::stamp(g::read(c.parent(),c.file())),original));
  std::cout<<"PASS 26th put denied before confirmation/backup/rename: nothing active or orphaned.\n";return 0;
 }
 if(mode==L"put"){
  {auto preview=admit(nullptr);bool asked=false;reject<pi::Denied>([&]{h::quarantine(v,preview,[&](const h::Prompt&p){asked=true;return answer(p);});});check(!asked&&h::load(v).rows==0);}
  phase="admit source, reject unconfirmed put";g::Ticket selection{g::borders_slot,from(original)};auto cap=admit(&selection);
  reject<pi::Denied>([&]{h::quarantine(v,cap,[](const h::Prompt&p){return h::Reply{false,p.plan.nonce,p.key};});});check(h::load(v).rows==0);
  reject<pi::Denied>([&]{h::quarantine(v,cap,[](const h::Prompt&p){return h::Reply{true,{},p.key};});});check(h::load(v).rows==0);
  phase="put flush backup and journal";auto q=h::quarantine(v,cap,answer);auto l=h::load(v);
  check(l.rows==3&&l.has&&!l.busy&&l.active.step==h::qDone&&l.active.plan.quarantine==q&&h::eq(l.active.plan.original,original)&&h::absent(cap.parent(),h::Node::leaf,{}));
  check(filesame(vroot/L"backup"/h::leaf(h::Node::copy,q),bytes)&&filesame(vroot/L"quarantine"/h::leaf(h::Node::qfile,q),bytes));
  std::cout<<"PASS put: owner answer bound, independent byte-verified backup, flushed INTENT/PREPARED/DONE; same original moved.\n";return 0;
 }
 phase="reopen enrollment + journal";auto state=h::load(v);
 if(mode==L"rinterrupted"){check(state.has&&!state.busy&&state.rows==3);struct Stop{};
  h::fixture_after_rprepared=[]{throw Stop{};};reject<Stop>([&]{h::restore(v,state.active.plan.quarantine,acquire,answer);});
  auto l=h::load(v);check(l.busy&&l.has&&!l.retry&&l.rows==4);std::cout<<"PASS stopped after actual durable restore PREPARED.\n";return 0;}
 if(mode==L"rcheck"){check(state.has&&state.busy&&!state.retry&&state.rows==4);auto q=state.active.plan.quarantine;bool asked=false;
  reject<pi::Denied>([&]{h::restore(v,q,acquire,[&](const h::Prompt&p){asked=true;return answer(p);});});
  check(!asked&&h::load(v).rows==4&&filesame(vroot/L"quarantine"/h::leaf(h::Node::qfile,q),bytes));
  std::cout<<"PASS fresh process cannot reuse an ambiguous PREPARED as a definite refusal.\n";return 0;}
 if(mode==L"pending-reopen"){check(state.busy&&!state.has&&state.rows==1);g::Ticket t{g::borders_slot,from(original)};auto cap=admit(&t);
  reject<pi::Denied>([&]{h::quarantine(v,cap,answer);});check(h::load(v).rows==1&&filesame(file,bytes));
  std::cout<<"PASS fresh process refuses old pending INTENT; no move or automatic retry.\n";return 0;}
 if(mode==L"pending"){check(state.rows==0);g::Ticket t{g::borders_slot,from(original)};auto cap=admit(&t);auto key=h::fresh();
  h::Plan interrupted{g::borders_slot,h::Dir::put,key,key,v.issued,original,h::owner_key(profile)};h::append(v,interrupted,h::qIntent,{});
  reject<pi::Denied>([&]{h::quarantine(v,cap,answer);});check(h::load(v).busy&&h::load(v).rows==1&&filesame(file,bytes));
  std::cout<<"PASS incomplete intent halts mutation; no automatic retry.\n";return 0;}
 if(mode==L"replay"){check(!state.has&&!state.busy&&state.rows==5);reject<pi::Denied>([&]{h::restore(v,h::fresh(),acquire,answer);});check(filesame(file,bytes));std::cout<<"PASS no active receipt after confirmed restore.\n";return 0;}
 check(state.has&&!state.busy&&state.rows==3);auto q=state.active.plan.quarantine;
 if(mode==L"tampered"){
  auto b=vroot/L"backup"/h::leaf(h::Node::copy,q);auto old=b;old+=L".original-fixture";check(MoveFileExW(b.c_str(),old.c_str(),0));newfile(b,bytes,sizeof(bytes)-1);
  reject<pi::Denied>([&]{h::restore(v,q,acquire,answer);});check(h::load(v).rows==3&&filesame(vroot/L"quarantine"/h::leaf(h::Node::qfile,q),bytes));
  std::cout<<"PASS equal bytes but replaced backup identity blocked; no PREPARED and no move.\n";return 0;}
 if(mode==L"collision"){
  phase="existing original cannot be overwritten";const char occupied[]="different plugin";newfile(file,occupied,sizeof(occupied)-1);
  reject<h::Collision>([&]{h::restore(v,q,acquire,answer);});auto after=h::load(v);check(after.rows==3&&after.has&&!after.busy&&filesame(file,occupied)&&
   filesame(vroot/L"quarantine"/h::leaf(h::Node::qfile,q),bytes)&&filesame(vroot/L"backup"/h::leaf(h::Node::copy,q),bytes));
  std::cout<<"PASS restore collision preserves original occupant, quarantined item and backup; no restore slots consumed.\n";return 0;}
 phase="restore denies wrong product ancestry / unconfirmed";auto wrong=evidence;wrong.keypath+=L".different";
 reject<pi::Denied>([&]{h::restore(v,q,[&](const h::Record&r){return h::restore_parent(root(pf),profile,wrong,r,LocalAcl{});},answer);});
 auto changed_profile=profile;changed_profile.product=L"{33333333-3333-4333-8333-333333333333}";auto consistent=evidence;consistent.product=changed_profile.product;
 reject<pi::Denied>([&]{h::restore(v,q,[&](const h::Record&r){return h::restore_parent(root(pf),changed_profile,consistent,r,LocalAcl{});},answer);});
 reject<pi::Denied>([&]{h::restore(v,q,acquire,[](const h::Prompt&p){return h::Reply{true,p.plan.nonce,{}};});});check(h::load(v).rows==3);
 phase="restore from durable record in fresh process";h::restore(v,q,acquire,answer);
 auto final=h::load(v);auto item=admit(nullptr);check(final.rows==5&&!final.has&&!final.busy&&h::eq(h::stamp(item.observed()),original)&&
  filesame(vroot/L"backup"/h::leaf(h::Node::copy,q),bytes));std::cout<<"PASS restore: original vendor name/FILE_ID/digest/timestamps after independent fixture process; independently verified backup retained; PREPARED/DONE flushed.\n";return 0;
 }catch(...){std::cerr<<"W1h fixture refused: "<<phase<<", win32="<<GetLastError()<<"\n";return 1;}}
