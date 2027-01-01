#include <cmath>
#include <iomanip>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
namespace {
double val(const std::map<std::string,std::string>& a,const std::string& k) {
    auto i=a.find(k);
    if(i==a.end()) throw std::runtime_error("missing "+k);
    std::size_t n=0;
    double v=std::stod(i->second,&n);
    if(n!=i->second.size() || !std::isfinite(v) || v<0)
        throw std::runtime_error("invalid "+k);
    return v;
}
void usage() {
    std::cout << "techbrute-ptemp-plan --erase-at-percent P --seconds-per-percent S --setup-seconds N --copy-seconds N --verify-seconds N --attempt-seconds N --handoff-seconds N\n"
              << "Plans an internal tRE-to-/ptemp copy and handoff. External tOSERK is not copied.\n"
              << "Timing planner only; it does not perform the copy or handoff.\n";
}
}
int main(int argc,char** argv) {
    try {
        std::map<std::string,std::string> a;
        for(int i=1;i<argc;i++) {
            std::string k=argv[i];
            if(k=="--help" || k=="-h") { usage(); return 0; }
            if(k.rfind("--",0)!=0 || i+1>=argc)
                throw std::runtime_error("expected --option value");
            if(!a.emplace(k,argv[++i]).second)
                throw std::runtime_error("duplicate option "+k);
        }
        const double erase=val(a,"--erase-at-percent");
        const double rate=val(a,"--seconds-per-percent");
        const double setup=val(a,"--setup-seconds");
        const double copy=val(a,"--copy-seconds");
        const double verify=val(a,"--verify-seconds");
        const double attempt=val(a,"--attempt-seconds");
        const double handoff=val(a,"--handoff-seconds");
        if(erase>100.0) throw std::runtime_error("erase percentage must be <=100");
        if(rate<=0.0) throw std::runtime_error("seconds-per-percent must be >0");
        constexpr double attempts=15.0, margin=30.0, handoffLead=15.0;
        const double attemptBudget=attempts*attempt;
        const double total=setup+copy+verify+attemptBudget+handoff+margin+handoffLead;
        const double trigger=erase-total/rate;
        std::cout<<std::fixed<<std::setprecision(2)
                 <<"PTEMP PLAN (INTERNAL tRE COPY; ESTIMATE ONLY)\n"
                 <<"source=internal_tRE\n"
                 <<"destination=/ptemp\n"
                 <<"erk_copy=NOT_REQUIRED_EXTERNAL\n"
                 <<"migration_scope=COMPLETE_tRE_FILESYSTEM_TREE_ONLY\n"
                 <<"attempts=15\n"
                 <<"attempt_budget_seconds="<<attemptBudget<<"\n"
                 <<"setup_seconds="<<setup<<"\n"
                 <<"copy_seconds="<<copy<<"\n"
                 <<"verification_seconds="<<verify<<"\n"
                 <<"handoff_seconds="<<handoff<<"\n"
                 <<"handoff_lead_seconds=15.00\n"
                 <<"preparation_margin_seconds=30.00\n"
                 <<"total_required_seconds="<<total<<"\n"
                 <<"sanitize_rate_seconds_per_percent="<<rate<<"\n"
                 <<"estimated_trigger_percent="<<trigger<<"\n";
        if(trigger<0.0) {
            std::cout<<"result=INSUFFICIENT_ESTIMATED_WINDOW\n"
                     <<"action=DO_NOT_ATTEMPT_SAME_DEVICE_PTEMP\n";
            return 2;
        }
        std::cout<<"result=TIMING_WINDOW_CALCULATED_NOT_VERIFIED\n"
                 <<"action=NO_COPY_OR_HANDOFF_PERFORMED_BY_PLANNER\n"
                 <<"warning=progress_and_lsblk_do_not_prove_a_safe_LBA_range\n";
        return 0;
    } catch(const std::exception& e) {
        std::cerr<<"techbrute-ptemp-plan: "<<e.what()<<"\n";
        usage();
        return 2;
    }
}
