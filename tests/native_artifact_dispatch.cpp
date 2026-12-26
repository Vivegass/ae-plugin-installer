// Real, non-elevated NTFS and local IPC, with account/token data supplied by the kernel.
// There is deliberately no artificial MSI product/component, registry or Windows dialog.
#define PI_NATIVE_EMBED_FOR_TEST
#define PI_W1G_FIXTURE
#define PI_W1F_SYNTHETIC
#define PI_W1H_FIXTURE
#define PI_W1I_FIXTURE
#include "../native/artifact_dispatch.cpp"
#include <filesystem>
#include <iostream>
namespace fs=std::filesystem;namespace j=pi::w1j;namespace i=pi::w1i;namespace a=pi::artifact_leaf;namespace g=pi::w1g;namespace h=pi::w1h;
static_assert(!std::is_constructible_v<a::Capability,pi::Lease,pi::Handle,g::State,a::Roots,bool>);
static_assert(!std::is_same_v<g::Capability,h::TransferCapability>&&std::is_same_v<a::Capability,h::TransferCapability>);
static_assert(h::policy_slot!=g::borders_slot&&h::record_version!=2&&i::wire!=1);
static const char* phase="initial";static void check(bool b){if(!b)throw 1;}struct LocalAcl{void operator()(HANDLE)const{};};
template<class X,class F>static void reject(F f){bool denied=false;try{f();}catch(const X&){denied=true;}check(denied);}
static fs::path here(){wchar_t x[32768]{};auto n=GetModuleFileNameW(nullptr,x,32768);check(n&&n<32768);return x;}
static pi::Handle ctl(const fs::path&p,bool d=false){pi::Handle f(CreateFileW(p.c_str(),d?(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|SYNCHRONIZE):
 (FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE),FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
 FILE_FLAG_OPEN_REPARSE_POINT|(d?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr));check(f.valid());return f;}
static void create(const fs::path&p,const void*d,DWORD n){pi::Handle f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 DWORD w=0;check(f.valid()&&WriteFile(f.h,d,n,&w,nullptr)&&w==n&&FlushFileBuffers(f.h));}
static pi::Lease root(const fs::path&p){pi::Lease l;l.handles.push_back(pi::open_fixture_root(p.c_str()));check(l.handles.back().valid());return l;}
static void mkdir(const fs::path&p){check(CreateDirectoryW(p.c_str(),nullptr));}
static void same_bytes(const fs::path&p,const std::string&s){auto f=ctl(p);check(h::length(f.h)==s.size());std::vector<char>b(s.size());DWORD n;
 check(ReadFile(f.h,b.data(),DWORD(b.size()),&n,nullptr)&&n==s.size()&&std::string(b.begin(),b.end())==s);}
template<class T>static T loadraw(const fs::path&p){auto f=ctl(p);T out{};DWORD n;check(h::length(f.h)==sizeof(out)&&ReadFile(f.h,&out,sizeof(out),&n,nullptr)&&n==sizeof(out));return out;}
static pi::Handle start(const std::wstring&m,const std::wstring&fixture,const h::Id&ch,const h::Id&q){auto exe=here();auto cmd=L"\""+exe.wstring()+L"\" --peer "+m+L" "+fixture+L" "+h::hexid(ch)+L" "+
 std::to_wstring(GetCurrentProcessId())+L" "+j::fixed_hex(q);STARTUPINFOW st{sizeof(st)};PROCESS_INFORMATION proc{};check(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,
 CREATE_NO_WINDOW,nullptr,exe.parent_path().c_str(),&st,&proc));pi::Handle thread(proc.hThread);return pi::Handle(proc.hProcess);}
struct Layout{
 fs::path base,pf,pi,trust,anchor,media,vendor,file,sibling,builtin,data,vroot,stamp;
 Layout(const std::wstring&id){(void)j::parse_hex<h::Id>(id.c_str());base=here().parent_path()/(L"pi-w1j-"+id);pf=base/L"Program Files";pi=pf/L"Pi";trust=pi/L"Trust";anchor=trust/L"artifact-borders-v1.bin";
 media=pf/L"Adobe"/L"Common"/L"Plug-ins"/L"7.0"/L"MediaCore";vendor=media/L"BorisFX"/L"Continuum";file=vendor/L"Borders.aex";sibling=vendor/L"Other.aex";builtin=media/L"AdobeBuiltin.aex";
 data=base/L"ProgramData";vroot=data/L"PiPluginInstaller"/L"ArtifactVault";stamp=base/L"preview.bin";}
};
static const std::string sample="plain harmless fixture with no MSI registration",neighbor="unrelated intact";
static void prepare(const Layout&l){mkdir(l.base);mkdir(l.pf);mkdir(l.pi);mkdir(l.trust);auto d=l.pf;for(auto seg:g::segments){d/=seg;mkdir(d);}
 mkdir(l.data);mkdir(l.data/L"PiPluginInstaller");mkdir(l.vroot);mkdir(l.vroot/L"backup");mkdir(l.vroot/L"quarantine");
 auto ledger=l.vroot/L"slot-borders.journal";create(ledger,"",0);create(l.file,sample.data(),DWORD(sample.size()));
 create(l.sibling,neighbor.data(),DWORD(neighbor.size()));create(l.builtin,neighbor.data(),DWORD(neighbor.size()));
 j::Anchor e{j::magic,1,sizeof(e),a::slot};e.client.fill('1');e.broker.fill('2'); // fixture enrollment only, never production pins
 e.roots={g::identity(ctl(l.pf,true).h,true),g::identity(ctl(l.media,true).h,true),g::identity(ctl(l.vendor,true).h,true)};
 e.vault={1,g::identity(ctl(l.vroot,true).h,true),g::identity(ctl(l.vroot/L"quarantine",true).h,true),g::identity(ctl(l.vroot/L"backup",true).h,true),g::identity(ctl(ledger).h,false)};
 create(l.anchor,&e,sizeof(e));auto enrolled=j::read_anchor(root(l.pf),LocalAcl{});auto c=a::admit(root(l.pf),enrolled.value.roots,nullptr,LocalAcl{});
 auto stamp=h::stamp(c.observed());create(l.stamp,&stamp,sizeof(stamp));}
int wmain(int argc,wchar_t**argv){try{
 pi::w1f::unelevated();check(pi::system32_imports_flag()&&SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));check(argc>=3);std::wstring mode=argv[1],key=argv[2];bool peer=mode==L"--peer";
 if(peer){check(argc==7);mode=argv[2];key=argv[3];}else check(argc==3);Layout l(key);
 if(mode==L"prepare"){check(!peer);phase="prepare fake folders";prepare(l);std::cout<<"PASS independent fresh synthetic enrollment, inventory without MSI\n";return 0;}
 bool put=mode==L"put",back=mode==L"restore",collision=mode==L"collision",cross=mode==L"msi-wire",wrongRoot=mode==L"scope"||mode==L"restore-scope",decline=mode==L"decline",stale=mode==L"stale";
 bool restoring=back||collision||mode==L"restore-scope";check(put||restoring||cross||wrongRoot||decline||stale||mode==L"grammar");
 auto original=loadraw<h::Stamp>(l.stamp);
 if(mode==L"grammar"){check(!peer);const wchar_t* bad[]={L"x",L"--artifact-put",L"C:\\arbitrary\\foo.aex"};
 reject<pi::Denied>([&]{(void)j::parse(3,bad,false);});reject<pi::Denied>([&]{(void)j::parse(3,bad,true);});
 auto tr=j::read_anchor(root(l.pf),LocalAcl{});auto old=tr.value;old.scope=g::borders_slot;reject<pi::Denied>([&]{j::validate(old);});old=tr.value;old.client=old.broker;reject<pi::Denied>([&]{j::validate(old);});old=tr.value;old.broker.fill('0');reject<pi::Denied>([&]{j::validate(old);});
 auto other=tr.value.roots;other.media_core.file[0]^=1;reject<pi::Denied>([&]{(void)a::admit(root(l.pf),other,nullptr,LocalAcl{});});
 static_assert(h::record_tag!=0x48314950);std::cout<<"PASS raw paths, wrong role, MSI enrollment, wrong root and empty trust rejected\n";return 0;}
 if(peer){
  auto route=j::parse_hex<h::Id>(argv[4]);auto pid=j::process_id(argv[5]);pi::Handle server(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));check(server.valid());
  auto q=j::parse_hex<h::Id>(argv[6]);auto stale_original=original;if(stale)stale_original.size++;
  std::wstring veto=restoring?j::fixed_hex(q):j::fixed_hex(stale_original);const wchar_t* cli[]={L"pi-client.exe",restoring?L"--artifact-restore":L"--artifact-put",veto.c_str()};
  try{auto c=j::parse(3,cli,false);auto pipe=i::dial(route,server.h,i::Deadline(12000));
   if(cross){i::Hello hi{};i::message(pipe.h,hi,false,i::Deadline(10000));i::Request old{1,g::borders_slot,h::Dir::put,route,hi.challenge,{},original};i::message(pipe.h,old,true,i::Deadline(10000));
    i::Status none{};i::message(pipe.h,none,false,i::Deadline(10000));return 2;}
   auto result=j::send(pipe.h,route,c);check((put||back)&&h::nz(result.quarantine));return 0;
  }catch(const pi::Denied&){return put||back?4:71;}}
 phase="load fixed anchor";auto tr=j::read_anchor(root(l.pf),LocalAcl{});auto e=tr.value;
 if(wrongRoot)e.roots.vendor.file[0]^=1;
 phase="scope-locked vault";h::Vault v(root(l.vroot),e.vault,LocalAcl{});auto before=h::load(v);check(restoring?(before.has&&before.rows==3):!before.has&&before.rows==0);
 auto q=restoring?before.active.plan.quarantine:h::Id{};if(collision)create(l.file,neighbor.data(),DWORD(neighbor.size()));
 phase="real OS authenticated local channel";auto who=i::expected_peer();auto route=h::fresh();auto pipe=i::endpoint(route,who);auto client=start(mode,key,route,q);
 auto route_s=h::hexid(route),pid_s=std::to_wstring(GetProcessId(client.h));const wchar_t* broker_cli[]={L"pi-broker.exe",L"--one",route_s.c_str(),pid_s.c_str()};auto cmd=j::parse(4,broker_cli,true);
 check(cmd.pid==GetProcessId(client.h));i::Deadline timeout(12000);i::connect(pipe.h,timeout);bool asked=false;
 try{auto session=i::SingleSession::receive(pipe.h,client.h,who,cmd.q,timeout);auto answer=[&](const h::Prompt&p){
  i::still_connected(pipe.h,client.h,who);asked=true;check(p.path==l.file.native()&&p.plan.slot==a::slot&&h::eq(p.plan.original,original)&&p.plan.owner==h::artifact_scope_key(e.roots));
  return h::Reply{!decline,p.plan.nonce,p.key};};
  phase="dispatch same durable artifact-only kernel";auto result=j::act(session,v,e,[&]{return root(l.pf);},LocalAcl{},answer);
  check((put||back)&&h::nz(result)&&session.deliver(pipe.h));}
 catch(const h::Collision&){check(collision&&!asked);}catch(const pi::Denied&){check(!(put||back)&&asked==decline);}
 if(!(put||back))pipe=pi::Handle{};DWORD rc=0;check(WaitForSingleObject(client.h,12000)==WAIT_OBJECT_0&&GetExitCodeProcess(client.h,&rc)&&rc==((put||back)?0:71));
 auto after=h::load(v);if(put){check(asked&&after.has&&!after.busy&&after.rows==3&&after.active.tag==h::record_tag&&after.active.version==3&&after.active.plan.slot==a::slot);
 same_bytes(l.vroot/L"backup"/h::leaf(h::Node::copy,after.active.plan.quarantine),sample);}
 else if(back){auto restored=a::admit(root(l.pf),e.roots,nullptr,LocalAcl{});check(asked&&!after.busy&&!after.has&&after.rows==5&&h::eq(h::stamp(restored.observed()),original));same_bytes(l.file,sample);}
 else if(mode==L"restore-scope"){check(!asked&&after.has&&!after.busy&&after.rows==3);same_bytes(l.vroot/L"quarantine"/h::leaf(h::Node::qfile,q),sample);}
 else if(collision){same_bytes(l.file,neighbor);check(after.has&&after.rows==3);auto parked=l.base/L"fixture-occupied-name";check(MoveFileExW(l.file.c_str(),parked.c_str(),0));}
 else{check(!after.has&&after.rows==0);same_bytes(l.file,sample);}
 same_bytes(l.sibling,neighbor);same_bytes(l.builtin,neighbor);std::wcout<<L"PASS "<<mode<<L": artifact ledger "<<after.rows<<L", sibling/built-in unchanged\n";return 0;
 }catch(...){std::cerr<<"W1j fixture refused at "<<phase<<", win32="<<GetLastError()<<"\n";return 1;}}