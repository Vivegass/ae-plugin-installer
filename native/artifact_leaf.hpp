// Artifact-only policy. No package ownership or MSI witness is manufactured here.
// Only lexical input is a fixed build-time basename; the GUI's ticket is a stale-selection veto.
#pragma once
namespace pi::artifact_leaf {
namespace g=pi::w1g;
static constexpr const wchar_t* impact=L"Это отдельный файл в общей папке эффектов. Принадлежность пакету не проверялась. Пакеты и реестр не изменяются.";
static constexpr DWORD slot=0x41525401; // ART01 != registered MSI Borders ticket
struct Roots{g::Key program_files,media_core,vendor;};
static_assert(sizeof(Roots)==72&&sizeof(g::Key)==24);
static void valid_roots(const Roots&r){require(r.program_files.volume&&r.program_files.volume==r.media_core.volume&&r.media_core.volume==r.vendor.volume&&
 r.program_files.file!=g::ID{}&&r.media_core.file!=g::ID{}&&r.vendor.file!=g::ID{}&&
 r.program_files.file!=r.media_core.file&&r.vendor.file!=r.program_files.file&&r.vendor.file!=r.media_core.file);}
template<class Policy>static Lease reach(Lease pf,const Roots&r,bool movable,Policy acl){valid_roots(r);require(!pf.handles.empty());
 auto base=pf.handles.back().h;acl(base);require(g::same(g::identity(base,true),r.program_files));
 for(size_t z=0;z<std::size(g::segments);++z){bool last=z+1==std::size(g::segments);
 auto x=(last&&movable)?g::transfer_parent(pf.handles.back().h):relative(pf.handles.back().h,g::segments[z],true);
 acl(x.h);auto k=g::identity(x.h,true);require(k.volume==r.program_files.volume);
 if(z==4){require(wcscmp(g::segments[z],L"MediaCore")==0&&g::same(k,r.media_core));}
 if(last)require(g::same(k,r.vendor));pf.handles.push_back(std::move(x));}return pf;}
class Capability;
template<class Policy>static Capability admit(Lease,const Roots&,const g::Ticket*,Policy);
class Capability{
 Lease chain_;Handle item_;g::State facts_;Roots roots_;bool movable_;
 Capability(Lease l,Handle f,g::State facts,Roots r,bool m):chain_(std::move(l)),item_(std::move(f)),facts_(std::move(facts)),roots_(r),movable_(m){}
 template<class Policy>friend Capability admit(Lease,const Roots&,const g::Ticket*,Policy);
public:
 Capability(const Capability&)=delete;Capability(Capability&&)=default;
 const g::State& observed()const{return facts_;}const Roots& scope()const{return roots_;}
 HANDLE parent()const{return chain_.handles.back().h;}HANDLE file()const{return item_.h;}bool movable()const{return movable_;}
};
template<class Policy>static Capability admit(Lease pf,const Roots&r,const g::Ticket* stale,Policy acl){require(!stale||stale->slot==slot);
 auto held=reach(std::move(pf),r,stale!=nullptr,acl);auto d=held.handles.back().h;auto f=g::exact_leaf(d,stale!=nullptr);
 acl(f.h);auto observed=g::read(d,f.h);require(g::dos(f.h)==g::dos(d)+L"\\"+g::registered_leaf&&(!stale||g::same(stale->observed,observed)));
 return Capability(std::move(held),std::move(f),std::move(observed),r,stale!=nullptr);}
} // namespace pi::artifact_leaf