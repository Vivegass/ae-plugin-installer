// Independent temporary directory per run, synthetic buffers only, no recursive cleanup.
#define PI_W1F_SYNTHETIC
#include "../native/fixture_transfer.cpp"
#include <filesystem>
#include <iostream>
#include <type_traits>
namespace f=pi::w1f;namespace fs=std::filesystem;using namespace f;
static_assert(!std::is_constructible_v<Journal,HANDLE>,"journal requires independent minted fixture authority");
static_assert(!std::is_constructible_v<Journal,Scope&,HANDLE>,"stream capability must never come from the caller");
static_assert(std::is_constructible_v<Journal,Scope&>,"open only from a minted scope");
static const char* phase="initial";static void check(bool yes){if(!yes)throw 13;}
static fs::path here(){wchar_t x[32768]{};auto n=GetModuleFileNameW(nullptr,x,32768);check(n&&n<32768);return fs::path(x).parent_path();}
static fs::path newdir(fs::path p){check(CreateDirectoryW(p.c_str(),nullptr));return p;}
static Hold open_dir(fs::path p){
 Hold h(CreateFileW(p.c_str(),FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|FILE_ADD_FILE|SYNCHRONIZE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,
 OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));check(h.h!=INVALID_HANDLE_VALUE);fingerprint(h.h,true);return h;
}
static void create(fs::path p,const char* data){
 Hold h(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));check(h.h!=INVALID_HANDLE_VALUE);DWORD n=0;
 check(WriteFile(h.h,data,DWORD(strlen(data)),&n,nullptr)&&n==strlen(data)&&FlushFileBuffers(h.h));
}
static Hold retained(fs::path p,bool movable){
 Hold h(CreateFileW(p.c_str(),FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE|(movable?DELETE:0),FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,nullptr));check(h.h!=INVALID_HANDLE_VALUE);return h;
}
// Independent observer for fixture assertions, never passed to Journal.
static Hold observe(const fs::path& p){Hold h(CreateFileW(p.c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ|FILE_SHARE_WRITE,
 nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));check(h.h!=INVALID_HANDLE_VALUE);return h;}
static Hold log_handle(fs::path p,DWORD disposition){
 Hold h(CreateFileW(p.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,nullptr,disposition,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 check(h.h!=INVALID_HANDLE_VALUE);fingerprint(h.h,false);return h;
}
struct Temp{
 fs::path root,sp,dp,bp,log;Hold base,src,dst,bak;Scope authority;
 Temp():root(newdir(here()/(L"pi-w1f-fixture-"+name(nonce()).substr(0,32)))),sp(newdir(root/L"source")),dp(newdir(root/L"quarantine")),bp(newdir(root/L"backup")),
 log(root/L"fixture.journal"),base(open_dir(root)),src(open_dir(sp)),dst(open_dir(dp)),bak(open_dir(bp)),authority(base.h){}
};
struct Sample{
 Id leaf;Hold file,backup;
 static Hold make(const fs::path& p,const char* b,bool rights){create(p,b);return retained(p,rights);}
 Sample(Temp& t,const char* bytes="inert fixture bytes",const char* bk="inert fixture bytes"):leaf(nonce()),
 file(make(t.sp/name(leaf),bytes,true)),backup(make(t.bp/name(leaf),bk,false)){}
 Lanes lane(Temp& t,bool restore=false){return{restore?t.dst.h:t.src.h,restore?t.src.h:t.dst.h,t.bak.h,file.h,backup.h};}
 Body body(Temp& t,bool back=false,Id prior={}){
   auto l=lane(t,back);return{2,back?Direction::restore:quarantine,nonce(),prior,leaf,fingerprint(l.source_parent,true),fingerprint(l.dest_parent,true),
          fingerprint(l.backup_parent,true),snapshot(file.h),snapshot(backup.h),t.authority.root_key(),t.authority.log_key()};
 }
};
template<class T,class Fn>static void reject(Fn fn){bool caught=false;try{fn();}catch(const T&){caught=true;}check(caught);}
static void assert_missing(const fs::path& p){check(GetFileAttributesW(p.c_str())==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND);}
int wmain(int argc,wchar_t**){
 if(argc!=1)return 64;
 try{
  unelevated();check(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));Temp t;
  phase="journal guard before content I/O";{
   Sample empty(t,"","");auto lh=observe(t.log);Journal local(t.authority);
   auto subject=snapshot(empty.file.h),backup=snapshot(empty.backup.h);
   reject<Denied>([&]{Journal duplicate_writer(t.authority);});
   check(size(lh.h)==0&&eq(snapshot(empty.file.h),subject)&&eq(snapshot(empty.backup.h),backup));
   phase="minted journal cannot be adopted";reject<Denied>([&]{Scope duplicate(t.base.h);});check(size(lh.h)==0);
   phase="foreign valid journal rejected";Temp foreign;Journal other(foreign.authority);Sample owned(foreign);Plan put(owned.body(foreign));Approval consent(put);perform(put,consent,owned.lane(foreign),other);
   auto previous=load(other);check(previous.rows==2&&previous.last.at(put.body.grant).state==verified);
   auto outside=empty.body(t);Plan p(outside);Approval a(p);
   reject<Denied>([&]{perform(p,a,empty.lane(t),other);});check(size(lh.h)==0&&load(other).rows==previous.rows&&eq(load(other).tail,previous.tail));
   phase="ledger used as resource role";for(bool as_backup:{false,true}){
    Plan p2(empty.body(t));auto l=empty.lane(t);
    if(as_backup){l.backup=lh.h;p2.body.backup.key=t.authority.log_key();}
    else{l.subject=lh.h;p2.body.subject.key=t.authority.log_key();}
    Approval a2(p2);reject<Denied>([&]{perform(p2,a2,l,local);});check(size(lh.h)==0&&p2.spent);
   }
   phase="hardlinked candidate rejected on metadata";auto original=t.sp/name(nonce()),alias=t.dp/name(nonce());create(original,"");
   check(CreateHardLinkW(alias.c_str(),original.c_str(),nullptr));auto linked=retained(alias,false);
   Plan dangling(empty.body(t));auto altered=empty.lane(t);altered.subject=linked.h;Approval da(dangling);
   reject<Denied>([&]{perform(dangling,da,altered,local);});check(size(linked.h)==0&&size(lh.h)==0);
   check(eq(snapshot(empty.file.h),subject)&&eq(snapshot(empty.backup.h),backup));
  }
  // An extra data stream on a fresh synthetic ledger must not be used, read, or overwritten.
  phase="named stream rejected";{
   Temp streams;const fs::path named=fs::path(streams.log.native()+L":fixture-marker");
   {Hold marker(CreateFileW(named.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
    check(marker.h!=INVALID_HANDLE_VALUE);BYTE data[]={0x51,0x52};DWORD written=0;
    check(WriteFile(marker.h,data,2,&written,nullptr)&&written==2&&FlushFileBuffers(marker.h));}
   reject<Denied>([&]{Journal unavailable(streams.authority);});check(size(observe(streams.log).h)==0);
   Hold reader(CreateFileW(named.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
   check(reader.h!=INVALID_HANDLE_VALUE&&size(reader.h)==2);BYTE got[2]{};DWORD received=0;
   check(ReadFile(reader.h,got,2,&received,nullptr)&&received==2&&got[0]==0x51&&got[1]==0x52);
  }
  phase="quarantine";Sample item(t);auto originally=snapshot(item.file.h);auto qbody=item.body(t);auto backup=snapshot(item.backup.h);
  {
   Journal j(t.authority);Plan plan(qbody);Approval approval(plan);perform(plan,approval,item.lane(t),j);
   check(eq(snapshot(open_leaf(t.dst.h,item.leaf).h),originally)&&eq(snapshot(item.backup.h),backup));
   assert_missing(t.sp/name(item.leaf));check(load(j).last.at(qbody.grant).state==verified&&load(j).rows==2);
   phase="one-use token";reject<Denied>([&]{perform(plan,approval,item.lane(t),j);});
  }
  {
   phase="restore after journal reopen";Journal j(t.authority);
   Plan restore(item.body(t,true,qbody.grant));Approval a(restore);perform(restore,a,item.lane(t,true),j);
   assert_missing(t.dp/name(item.leaf));check(eq(snapshot(open_leaf(t.src.h,item.leaf).h),originally)&&eq(snapshot(item.backup.h),backup));
   check(load(j).last.at(restore.body.grant).state==verified&&load(j).rows==4);
   phase="fresh token reuse";Plan replay(qbody);Approval ra(replay);reject<Denied>([&]{perform(replay,ra,item.lane(t),j);});
   phase="second restore disallowed";Plan repeat(item.body(t,true,qbody.grant));Approval rep(repeat);reject<Denied>([&]{perform(repeat,rep,item.lane(t,true),j);});
   check(!load(j).last.count(repeat.body.grant));
   phase="collision after plan";Sample col(t);Plan cp(col.body(t));Approval ca(cp);create(t.dp/name(col.leaf),"existing destination");
   auto existing=snapshot(open_leaf(t.dst.h,col.leaf).h);reject<Conflict>([&]{perform(cp,ca,col.lane(t),j);});
   check(eq(snapshot(open_leaf(t.dst.h,col.leaf).h),existing)&&eq(snapshot(open_leaf(t.src.h,col.leaf).h),cp.body.subject)&&load(j).last.at(cp.body.grant).state==refused);
   Plan retry(cp.body);Approval cra(retry);reject<Denied>([&]{perform(retry,cra,col.lane(t),j);});
   phase="backup not matching";Sample corrupt(t,"aaa","bbb");Plan bp(corrupt.body(t));Approval ba(bp);reject<Denied>([&]{perform(bp,ba,corrupt.lane(t),j);});
   assert_missing(t.dp/name(corrupt.leaf));check(load(j).last.at(bp.body.grant).state==refused);
   phase="substituted source handle";Sample x(t),y(t);Plan xp(x.body(t));Approval xa(xp);auto lane=x.lane(t);
   check(eq(snapshot(x.file.h).hash,snapshot(y.file.h).hash)&&!eq(snapshot(x.file.h).key,snapshot(y.file.h).key));lane.subject=y.file.h;
   reject<Denied>([&]{perform(xp,xa,lane,j);});assert_missing(t.dp/name(x.leaf));check(!load(j).last.count(xp.body.grant));
   phase="stale metadata";Plan stale(x.body(t));stale.body.subject.written^=1;Approval sa(stale);reject<Denied>([&]{perform(stale,sa,x.lane(t),j);});
   phase="absent/mismatched consent";Plan first(x.body(t)),second(y.body(t));Approval other(second);auto count=load(j).rows;
   reject<Denied>([&]{perform(first,other,x.lane(t),j);});check(first.spent&&other.spent&&load(j).rows==count+2&&load(j).last.at(first.body.grant).state==refused);
   Plan reapprove(first.body);Approval fresh(reapprove);reject<Denied>([&]{perform(reapprove,fresh,x.lane(t),j);});
   phase="backup cloned elsewhere";Plan clone(x.body(t));Approval cl(clone);auto wrong=x.lane(t);wrong.backup=y.backup.h;
   reject<Denied>([&]{perform(clone,cl,wrong,j);});check(!load(j).last.count(clone.body.grant));
   phase="restore collision leaves both";Sample grouped(t);Plan qp(grouped.body(t));Approval qa(qp);perform(qp,qa,grouped.lane(t),j);
   Plan rp(grouped.body(t,true,qp.body.grant));Approval rpa(rp);create(t.sp/name(grouped.leaf),"new plugin at original location");
   auto occupant=snapshot(open_leaf(t.src.h,grouped.leaf).h);reject<Conflict>([&]{perform(rp,rpa,grouped.lane(t,true),j);});
   check(eq(snapshot(open_leaf(t.src.h,grouped.leaf).h),occupant)&&eq(snapshot(open_leaf(t.dst.h,grouped.leaf).h),qp.body.subject)&&load(j).last.at(rp.body.grant).state==refused);
   phase="post-move interruption";Sample crash(t);Plan pp(crash.body(t));Approval pa(pp);reject<Review>([&]{perform(pp,pa,crash.lane(t),j,true);});
   check(load(j).pending==pp.body.grant&&eq(snapshot(open_leaf(t.dst.h,crash.leaf).h),pp.body.subject));
  }
  phase="reopened pending blocks all mutation";{
   Journal j(t.authority);check(nonzero(load(j).pending));
   Sample z(t);Plan p(z.body(t));Approval a(p);reject<Review>([&]{perform(p,a,z.lane(t),j);});assert_missing(t.dp/name(z.leaf));
  }
  phase="torn journal rejected";{auto lh=log_handle(t.log,OPEN_EXISTING);seek(lh.h,LONGLONG(size(lh.h)));BYTE v=0x5a;DWORD n=0;
   check(WriteFile(lh.h,&v,1,&n,nullptr)&&n==1&&FlushFileBuffers(lh.h));}
  {Journal j(t.authority);reject<Review>([&]{load(j);});}
  std::cout<<"PASS internally opened default ledger; extra stream rejected with marker/default unchanged; pre-I/O guards (alias, hardlink, foreign scope, role mix); native NTFS handle-relative no-replace: quarantine and verified restore same FILE_ID/hash/time; reopened journal; collision preserves both files; wrong backup / matching bytes with wrong ID / stale metadata / mismatch consent rejected; successful and failed nonce replay blocked; pending after simulated interruption and torn journal block mutation.\n";return 0;
 }catch(const Conflict&){std::cerr<<"unexpected collision at "<<phase<<"\n";return 1;}
 catch(...){std::cerr<<"fixture stopped at "<<phase<<", win32="<<GetLastError()<<"\n";return 1;}
}
