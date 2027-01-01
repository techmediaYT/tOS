#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

namespace {
double number(const std::map<std::string,std::string>& a,const std::string& k) {
    auto it=a.find(k);
    if(it==a.end()) throw std::runtime_error("missing required option "+k);
    std::size_t used=0;
    double v=std::stod(it->second,&used);
    if(used!=it->second.size() || !std::isfinite(v) || v<0)
        throw std::runtime_error("invalid non-negative number for "+k);
    return v;
}
void usage() {
    std::cout <<
      "techbrute-ptemp-plan --erase-at-percent P --seconds-per-percent S "
      "--setup-seconds N --copy-seconds N --verify-seconds N "
      "--attempt-seconds N [--handoff-seconds N]\n"
      "Calculates a conservative /ptemp preparation trigger. Planning only; "
      "does not inspect or write a disk.\n";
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
        const double eraseAt=number(a,"--erase-at-percent");
        const double rate=number(a,"--seconds-per-percent");
        const double setup=number(a,"--setup-seconds");
        const double copy=number(a,"--copy-seconds");
        const double verify=number(a,"--verify-seconds");
        const double attempt=number(a,"--attempt-seconds");
        const double handoff=number(a,"--handoff-seconds");
        if(eraseAt>100.0) throw std::runtime_error("--erase-at-percent must be <= 100");
        if(rate<=0.0) throw std::runtime_error("--seconds-per-percent must be > 0");
        constexpr double attempts=15.0;
        constexpr double startMargin=30.0;
        constexpr double handoffLead=15.0;
        const double attemptBudget=attempts*attempt;
        const double work=setup+copy+verify+attemptBudget+handoff;
        const double total=work+startMargin+handoffLead;
        const double progressBudget=total/rate;
        const double trigger=eraseAt-progressBudget;
        std::cout<<std::fixed<<std::setprecision(2);
        std::cout<<"PTEMP PLAN (ESTIMATE ONLY)\n"
                 <<"attempts="<<static_cast<int>(attempts)<<"\n"
                 <<"attempt_budget_seconds="<<attemptBudget<<"\n"
                 <<"setup_seconds="<<setup<<"\n"
                 <<"copy_seconds="<<copy<<"\n"
                 <<"verification_seconds="<<verify<<"\n"
                 <<"handoff_seconds="<<handoff<<"\n"
                 <<"handoff_lead_seconds="<<handoffLead<<"\n"
                 <<"preparation_margin_seconds="<<startMargin<<"\n"
                 <<"total_required_seconds="<<total<<"\n"
                 <<"sanitize_rate_seconds_per_percent="<<rate<<"\n"
                 <<"estimated_trigger_percent="<<trigger<<"\n";
        if(trigger<0.0) {
            std::cout<<"result=INSUFFICIENT_ESTIMATED_WINDOW\n"
                     <<"action=DO_NOT_ATTEMPT_SAME_DEVICE_PTEMP\n";
            return 2;
        }
        std::cout<<"result=TIMING_WINDOW_CALCULATED_NOT_VERIFIED\n"
                 <<"action=NO_DISK_WRITES_OR_PROCESS_MIGRATION_PERFORMED\n"
                 <<"warning=lsblk_and_percentage_estimates_do_not_prove_a_completed_or_safe_LBA_range\n";
        return 0;
    } catch(const std::exception& e) {
        std::cerr<<"techbrute-ptemp-plan: "<<e.what()<<"\n";
        usage();
        return 2;
    }
}
