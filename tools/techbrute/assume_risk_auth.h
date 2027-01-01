#pragma once
#include <security/pam_appl.h>
#include <pwd.h>
#include <shadow.h>
#include <unistd.h>
#include <termios.h>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
namespace techbrute {
struct PamConversationData { std::string account; };
inline int pam_conversation(int count,const pam_message **messages,pam_response **responses,void *opaque) {
 if(count<=0||!messages||!responses)return PAM_CONV_ERR;
 auto *data=static_cast<PamConversationData*>(opaque);
 auto *reply=static_cast<pam_response*>(calloc(static_cast<size_t>(count),sizeof(pam_response)));
 if(!reply)return PAM_BUF_ERR;
 for(int i=0;i<count;++i) {
  if(!messages[i]){free(reply);return PAM_CONV_ERR;}
  const int style=messages[i]->msg_style;
  if(style==PAM_PROMPT_ECHO_OFF) {
   std::cerr<<(messages[i]->msg?messages[i]->msg:"Password: ")<<std::flush;
   termios oldState{}, hiddenState{}; bool echoDisabled=false;
   if(isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO,&oldState)==0) {
    hiddenState=oldState; hiddenState.c_lflag &= static_cast<tcflag_t>(~ECHO);
    echoDisabled=(tcsetattr(STDIN_FILENO,TCSAFLUSH,&hiddenState)==0);
   }
   std::string secret; const bool readOk=static_cast<bool>(std::getline(std::cin,secret));
   if(echoDisabled) { (void)tcsetattr(STDIN_FILENO,TCSAFLUSH,&oldState); std::cerr<<"\\n"; }
   if(!readOk){if(!secret.empty())explicit_bzero(secret.data(),secret.size());free(reply);return PAM_CONV_ERR;}
   reply[i].resp=strdup(secret.c_str());if(!secret.empty())explicit_bzero(secret.data(),secret.size());
   if(!reply[i].resp){free(reply);return PAM_BUF_ERR;}
  } else if(style==PAM_PROMPT_ECHO_ON) {
   reply[i].resp=strdup(data->account.c_str());if(!reply[i].resp){free(reply);return PAM_BUF_ERR;}
  } else if(style==PAM_TEXT_INFO||style==PAM_ERROR_MSG) std::cerr<<(messages[i]->msg?messages[i]->msg:"")<<"\n";
  else {free(reply);return PAM_CONV_ERR;}
 }
 *responses=reply;return PAM_SUCCESS;
}
inline bool authenticate_account(const std::string& account) {
 PamConversationData data{account};pam_conv conversation{pam_conversation,&data};pam_handle_t *handle=nullptr;
 int status=pam_start("login",account.c_str(),&conversation,&handle);
 if(status==PAM_SUCCESS)status=pam_authenticate(handle,0);
 if(status==PAM_SUCCESS)status=pam_acct_mgmt(handle,0);
 if(handle)pam_end(handle,status);
 if(status!=PAM_SUCCESS)std::cerr<<"Authentication failed for account '"<<account<<"'.\n";
 return status==PAM_SUCCESS;
}
inline bool root_password_is_usable() {
 struct spwd *entry=getspnam("root");if(!entry||!entry->sp_pwdp||entry->sp_pwdp[0]=='\0')return false;
 const std::string hash=entry->sp_pwdp;return hash[0]!='!'&&hash[0]!='*';
}
inline bool authorize_assume_risk() {
 constexpr const char *phrase="I understand the risks of this operation";
 std::cerr<<"\nEXTREME RISK OVERRIDE REQUESTED. Permanent data loss, overwritten files, and continued operation despite failing hardware are possible.\nType exactly: "<<phrase<<"\n> "<<std::flush;
 std::string typed;if(!std::getline(std::cin,typed)||typed!=phrase){std::cerr<<"Confirmation did not match; cancelled.\n";return false;}
 const uid_t caller=getuid();struct passwd *user=getpwuid(caller);
 if(!user||!user->pw_name){std::cerr<<"Cannot identify invoking account; refusing override.\n";return false;}
 if(!authenticate_account(user->pw_name))return false;
 if(caller!=0) {
  if(!root_password_is_usable()){std::cerr<<"Root has no usable password or is locked; refusing override.\n";return false;}
  if(!authenticate_account("root"))return false;
 }
 std::cerr<<"Extreme-risk authorization accepted. The same-physical-device source/destination prohibition remains absolute.\n";return true;
}
}
