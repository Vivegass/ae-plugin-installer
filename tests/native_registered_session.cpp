// Untouched W1h v2 harness prepares/verifies only a private generated tree.
#define wmain w1h_frozen_entry
#include "native_registered_transfer.cpp"
#undef wmain
#define PI_W1I_FIXTURE
#define PI_W1I_FROZEN_FIXTURE_ALREADY_INCLUDED
#include "../native/registered_session.cpp"
namespace i=pi::w1i;static constexpr DWORD denied_exit=71;
static std::wstring self(){wchar_t x[32768]{};auto n=GetModuleFileNameW(nullptr,x,32768);check(n&&n<32768);return std::wstring(x,n);}
static h::Id parse(const std::wstring& x){check(x.size()==32&&x.find_first_not_of(L"0123456789abcdef")==x.npos);h::Id out{};
 for(size_t k=0;k<16;k++)out[k]=BYTE(std::stoul(x.substr(2*k,2),nullptr,16));check(h::nz(out));return out;}
static pi::Handle child(const std::wstring&m,const std::wstring&key,const h::Id&r,const h::Id&active){
 auto exe=self();auto cmd=L"\""+exe+L"\" --peer "+m+L" "+key+L" "+h::hexid(r)+L" "+std::to_wstring(GetCurrentProcessId())+L" "+(h::nz(active)?h::hexid(active):std::wstring(32,L'0'));
 STARTUPINFOW st{sizeof(st)};PROCESS_INFORMATION proc{};check(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,here().c_str(),&st,&proc));
 pi::Handle thread(proc.hThread);return pi::Handle(proc.hProcess);}
static DWORD join(HANDLE child){DWORD rc=0;check(WaitForSingleObject(child,12000)==WAIT_OBJECT_0&&GetExitCodeProcess(child,&rc));return rc;}
int wmain(int argc,wchar_t**argv){try{
 check(argc>=3);f::unelevated();check(pi::system32_imports_flag()&&SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
 std::wstring mode=argv[1],key=argv[2];if(mode==L"prepare"||mode==L"replay")return w1h_frozen_entry(argc,argv);
 bool peer=mode==L"--peer";if(peer){check(argc==7);mode=argv[2];key=argv[3];}else check(argc==3);
 (void)parse(key);check(mode==L"put"||mode==L"restore"||mode==L"decline"||mode==L"badpeer"||mode==L"badframe"||mode==L"stale");
 bool success=mode==L"put"||mode==L"restore",back=mode==L"restore";
 auto stage=here()/(L"pi-w1h-"+key),pf=stage/L"Program Files",vroot=stage/L"ProgramData"/L"PiPluginInstaller"/L"RegisteredVault";
 auto file=pf/L"Adobe"/L"Common"/L"Plug-ins"/L"7.0"/L"MediaCore"/L"BorisFX"/L"Continuum"/L"Borders.aex";auto original=saved<h::Stamp>(stage/L"original-fixture-ticket.bin");
 if(peer){
  auto route=parse(argv[4]);auto pid=std::stoul(argv[5]);pi::Handle server(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));check(server.valid());
  auto q=back?parse(argv[6]):h::Id{};try{auto pipe=i::dial(route,server.h,i::Deadline(10000));
   if(mode==L"badframe"){i::Hello hi{};i::message(pipe.h,hi,false,i::Deadline(10000));i::Request bad{1,g::borders_slot,h::Dir::put,route,{}, {},original};i::message(pipe.h,bad,true,i::Deadline(10000));
    i::Status no{};i::message(pipe.h,no,false,i::Deadline(10000));return 2;}
   auto rc=i::request(pipe.h,route,[&](const i::Hello&hi){auto veto=back?h::Stamp{}:original;if(mode==L"stale")veto.size++;
   return i::Request{1,g::borders_slot,back?h::Dir::back:h::Dir::put,route,hi.challenge,q,veto};});
   check(success&&h::nz(rc.quarantine)&&(!back||q==rc.quarantine));return 0;
  }catch(const pi::Denied&){return success?3:denied_exit;}
 }
 phase="actual local token and logon";auto own=i::token(GetCurrentProcess());
 auto rawfacts=i::identity(own.h);check(rawfacts.interactive&&!rawfacts.elevated);
 auto expected=i::expected_peer();auto route=h::fresh();
 auto issued=saved<h::Enroll>(stage/L"minted-fixture-enrollment.bin");h::Vault v(root(vroot),issued,LocalAcl{});auto before=h::load(v);
 check(back?(before.rows==3&&before.has):(!before.has&&before.rows==0));auto q=back?before.active.plan.quarantine:h::Id{};
 phase="local-only private first pipe instance";auto pipe=i::endpoint(route,expected);
 phase="spawn exact test image client";auto client=child(mode,key,route,q);check(client.valid());
 phase="connect genuine process";i::Deadline exchange(12000);i::connect(pipe.h,exchange);
 auto sha=digest();g::Profile profile{L"{11111111-1111-4111-8111-111111111111}",L"{22222222-2222-4222-8222-222222222222}",sha.c_str(),true};
 g::MsiWitness evidence{true,true,profile.product,profile.component,file.native()};
 bool shown=false,entered=false;try{
  phase="kernel-authenticated client message";auto expect=expected;if(mode==L"badpeer")expect.auth.LowPart^=1;
  auto s=i::SingleSession::receive(pipe.h,client.h,expect,route,exchange);
  phase="same registered W1h executor";auto resolve=[&](const g::Ticket&t){entered=true;return g::resolve(root(pf),profile,evidence,g::borders_slot,&t,LocalAcl{});};
  auto parent=[&](const h::Record&r){entered=true;return h::restore_parent(root(pf),profile,evidence,r,LocalAcl{});};
  auto answer=[&](const h::Prompt&p){i::still_connected(pipe.h,client.h,expected);shown=true;check(p.path==file.native()&&h::eq(p.plan.original,original)&&p.plan.slot==g::borders_slot);
   i::still_connected(pipe.h,client.h,expected);return h::Reply{mode!=L"decline",p.plan.nonce,p.key};};
  h::Id result{};try{result=i::execute(s,v,resolve,parent,answer);}catch(const pi::Denied&){
   bool second=false;reject<pi::Denied>([&]{s.take([&](const i::Request&){second=true;return h::Id{};});});check(!second);throw;}
  check(success&&shown&&entered&&h::nz(result)&&s.deliver(pipe.h));bool again=false;
  reject<pi::Denied>([&]{s.take([&](const i::Request&){again=true;return h::Id{};});});check(!again);
 }catch(const pi::Denied&){if(success){std::cout<<"phase="<<phase<<", win32="<<GetLastError()<<"\n";return 4;}
  if(mode==L"badframe"||mode==L"badpeer")check(!shown&&!entered);
  if(mode==L"decline")check(shown&&entered);if(mode==L"stale")check(!shown&&entered);}
 // Do not disconnect a successful exchange until the peer actually consumed the acknowledgement.
 if(!success)pipe=pi::Handle{};check(join(client.h)==(success?0:denied_exit));
 auto final=h::load(v);if(back){auto restored=g::resolve(root(pf),profile,evidence,g::borders_slot,nullptr,LocalAcl{});
 check(!final.has&&!final.busy&&final.rows==5&&h::eq(h::stamp(restored.observed()),original));}
 else if(success){check(final.has&&!final.busy&&final.rows==3&&h::eq(final.active.plan.original,original));}
 else{check(!final.has&&!final.busy&&final.rows==0&&filesame(file,bytes));}
 std::wcout<<L"PASS "<<mode<<L": real separate unelevated processes, Windows local pipe, fixture ledger rows="<<final.rows<<L"\n";return 0;
 }catch(...){std::cerr<<"W1i refused at "<<phase<<", win32="<<GetLastError()<<"\n";return 1;}}