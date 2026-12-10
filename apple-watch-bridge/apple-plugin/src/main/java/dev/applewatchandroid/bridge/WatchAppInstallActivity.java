package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.content.Intent;
import android.os.*;
import android.view.WindowManager;
import android.view.View;
import android.widget.*;
import java.nio.file.*;
import java.util.*;

/** Signature-protected document picker and review screen; signing stays in the private account worker. */
public final class WatchAppInstallActivity extends Activity {
    private final Handler main=new Handler(Looper.getMainLooper());
    private AppleAuthenticationBroker authentication;
    private TextView status,details;
    private ProgressBar progress;
    private Spinner teams;
    private Button choose,install,cancel,certificates;
    private final List<String> teamIds=new ArrayList<>();
    private String job,pair,epoch,target;
    private boolean busy,destroyed,installing,finishedJob;
    private long registryDeadline;
    private static final String DEVELOPER_MODE_STEPS="On Watch: Settings → Privacy & Security → Developer Mode. Turn it on and allow Watch to restart. After restarting, confirm Turn On if asked, then unlock Watch and let it reconnect.";
    private final Runnable poll=new Runnable(){@Override public void run(){if(destroyed)return;refreshProgress();main.postDelayed(this,750);}};
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        authentication=new AppleAuthenticationBroker(this);
        if(getIntent().getBooleanExtra("pickOnly",false)) {
            if(saved==null)startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),1);
            return;
        }
        var layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);layout.setPadding(32,48,32,32);
        var title=new TextView(this);title.setText("Install a Watch app");title.setTextSize(24);layout.addView(title);
        var explanation=new TextView(this);explanation.setText("Choose an unsigned standalone watchOS 10 IPA. AWC signs a private copy with your Apple Account and installs it on your connected Watch. Personal-team apps expire and need signing again.\n");layout.addView(explanation);
        status=new TextView(this);status.setTextSize(17);layout.addView(status);
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setMax(100);progress.setVisibility(View.GONE);layout.addView(progress);
        teams=new Spinner(this);layout.addView(teams);
        certificates=new Button(this);certificates.setText("Review signing certificates");layout.addView(certificates);
        certificates.setOnClickListener(view->reviewCertificates());
        details=new TextView(this);details.setTextSize(17);layout.addView(details);
        choose=new Button(this);choose.setText("Choose IPA");layout.addView(choose);
        choose.setOnClickListener(view->{var intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);startActivityForResult(intent,1);});
        install=new Button(this);install.setText("Sign and install on Watch");layout.addView(install);install.setEnabled(false);install.setOnClickListener(view->begin());
        cancel=new Button(this);cancel.setText("Cancel installation");layout.addView(cancel);cancel.setEnabled(false);cancel.setOnClickListener(view->{if(job!=null)try{Files.write(directory().resolve("cancel"),new byte[0]);status.setText("Canceling…");}catch(Exception ignored){ }});
        var close=new Button(this);close.setText("Close");layout.addView(close);close.setOnClickListener(view->finish());
        var scroll=new ScrollView(this);scroll.addView(layout);setContentView(scroll);
        scroll.setOnApplyWindowInsetsListener((view,insets)->{
            var safe=insets.getInsets(android.view.WindowInsets.Type.systemBars()|android.view.WindowInsets.Type.displayCutout()|android.view.WindowInsets.Type.ime());
            view.setPadding(safe.left,safe.top,safe.right,safe.bottom);return insets;
        });scroll.requestApplyInsets();
        if(saved!=null){job=saved.getString("job");installing=saved.getBoolean("installing");finishedJob=saved.getBoolean("finishedJob");details.setText(saved.getString("details",""));}
        else {
            String selectedPair=PluginWatchLink.currentPairing();
            UUID current=WatchAppInstallProgress.currentJob(getFilesDir().toPath(),selectedPair);
            if(current!=null){job=current.toString();installing=true;details.setText(String.valueOf(WatchAppInstallProgress.read(getFilesDir().toPath(),selectedPair).getOrDefault("appName","Watch app")));}
        }
        loadTeams();poll.run();
    }
    private void reviewCertificates(){
        if(busy || teamIds.isEmpty())return;
        String team=teamIds.get(teams.getSelectedItemPosition());var arguments=new Bundle();arguments.putString("teamId",team);
        busy(true);status.setText("Reading existing development certificates…");
        request("watchAppCertificates",arguments,result->{
            busy(false);
            try {
                if(!"CERTIFICATES_READY".equals(result.getString("status")))throw new IllegalStateException();
                var values=new org.json.JSONArray(result.getString("developerCertificates"));
                if(values.length()==0){status.setText("Apple returned no development certificates. A pending request may still be holding its slot.");return;}
                String[] labels=new String[values.length()];
                for(int i=0;i<values.length();i++){var value=values.getJSONObject(i);labels[i]=value.getString("name")+" • "+value.getString("serialSuffix")+"\nExpires "+value.getString("expires");}
                new android.app.AlertDialog.Builder(this).setTitle("Existing development certificates")
                    .setItems(labels,(dialog,index)->{
                        try {
                            var value=values.getJSONObject(index);String ref=value.getString("ref"),name=value.getString("name");
                            new android.app.AlertDialog.Builder(this).setTitle("Revoke “"+name+"”?")
                                .setMessage("Apps signed with this certificate may stop opening until they are signed again. Only revoke a certificate you no longer need. Your saved Watch pairing and Apple Account will be kept.")
                                .setNegativeButton("Keep certificate",null).setPositiveButton("Revoke certificate",(confirmation,which)->{
                                    var selected=new Bundle();selected.putString("teamId",team);selected.putString("certificateRef",ref);busy(true);status.setText("Revoking the selected certificate…");
                                    request("watchAppRevokeCertificate",selected,reply->{busy(false);status.setText("CERTIFICATE_REVOKED".equals(reply.getString("status"))?"Selected certificate revoked. Choose your IPA again, then sign and install.":"Revocation did not complete. "+reply.getString("status","UNAVAILABLE")+numericError(reply));});
                                }).show();
                        }catch(org.json.JSONException unavailable){status.setText("Certificate details changed. Refresh the list.");}
                    }).setNegativeButton("Close",null).show();
                status.setText("Certificate limit reached? Review this list and keep certificates used by your other apps.");
            }catch(Exception unavailable){status.setText("Could not read signing certificates. "+result.getString("status","UNAVAILABLE")+numericError(result));}
        });
    }
    private void loadTeams(){
        busy(true);if(job==null)status.setText("Reading your Apple development teams…");
        request("appleAuthDeveloperTeams",new Bundle(),result->{
            busy(false);teamIds.clear();var labels=new ArrayList<String>();
            try {
                if(!"DEVELOPER_TEAMS_READY".equals(result.getString("status")))throw new IllegalStateException();
                var values=new org.json.JSONArray(result.getString("developerTeams"));
                for(int i=0;i<values.length();i++){var value=values.getJSONObject(i);teamIds.add(value.getString("id"));labels.add(value.getString("name")+" ("+value.getString("id")+")");}
                teams.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));
                if(job==null)status.setText("Choose an app, then review the development team before installing.");
            }catch(Exception unavailable){if(job==null)status.setText("Development teams are unavailable. Return to Watch apps and refresh app-signing authorization.\n"+result.getString("status","UNAVAILABLE")+numericError(result));}
            updateButtons();
        });
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(getIntent().getBooleanExtra("pickOnly",false)) {
            if(request!=1 || result!=RESULT_OK || data==null || data.getData()==null){setResult(RESULT_CANCELED);finish();return;}
            var arguments=new Bundle();arguments.putString("contentUri",data.getData().toString());
            authentication.request(UUID.randomUUID().toString(),"watchAppImport",arguments,reply->{
                var response=new Intent();for(String key:List.of("status","installJob","appName","bundleIdentifier","minimumWatchOs","installError"))if(reply.getString(key)!=null)response.putExtra(key,reply.getString(key));
                setResult(RESULT_OK,response);finish();
            });return;
        }
        if(request!=1 || result!=RESULT_OK || data==null || data.getData()==null)return;
        busy(true);installing=false;finishedJob=false;job=null;progress.setVisibility(View.GONE);status.setText("Checking the selected IPA…");
        Bundle arguments=new Bundle();arguments.putString("contentUri",data.getData().toString());
        request("watchAppImport",arguments,reply->{busy(false);
            if(!"APP_READY_FOR_SIGNING".equals(reply.getString("status"))){status.setText("Could not import this app.\n"+reply.getString("installError",reply.getString("status","UNAVAILABLE")));return;}
            job=reply.getString("installJob");details.setText(reply.getString("appName")+"\n"+reply.getString("bundleIdentifier")+"\nRequires watchOS "+reply.getString("minimumWatchOs")+"\n\nSigning gives this copy a unique identifier for your team.\n");
            status.setText("Ready to sign. Keep Watch nearby and unlocked.");updateButtons();
        });
    }
    private void begin(){
        if(busy || job==null || teamIds.isEmpty())return;
        pair=PluginWatchLink.currentPairing();UUID ready=PluginWatchLink.readyEpoch();
        if(pair==null || ready==null){status.setText("Connect your Watch, then try again.");return;}
        if(!pair.equals(getSharedPreferences("watch_app_install",MODE_PRIVATE).getString("developerModeReminderAcknowledgedPair",null))) {
            final String selectedPair=pair;
            new android.app.AlertDialog.Builder(this).setTitle("Enable Developer Mode on Watch")
                .setMessage("Apple requires Developer Mode for development-signed apps.\n\n"+DEVELOPER_MODE_STEPS)
                .setNegativeButton("Not yet",null).setPositiveButton("I've enabled it",(dialog,which)->{
                    getSharedPreferences("watch_app_install",MODE_PRIVATE).edit().putString("developerModeReminderAcknowledgedPair",selectedPair).apply();begin();
                }).show();return;
        }
        epoch=ready.toString();target=UUID.randomUUID().toString();
        busy(true);status.setText("Checking the connected Watch identity…");registryDeadline=SystemClock.elapsedRealtime()+60_000;
        if(!PluginWatchLink.sendCommand("REQUEST_REGISTRY",UUID.fromString(target),ready)){busy(false);status.setText("Watch is not connected.");return;}
        waitForTarget();
    }
    private void waitForTarget(){
        if(destroyed)return;
        if(!pair.equals(PluginWatchLink.currentPairing()) || !epoch.equals(String.valueOf(PluginWatchLink.readyEpoch()))){busy(false);status.setText("Watch connection changed. Retry on the current connection.");return;}
        try{WatchAppSigningJobs.target(getFilesDir().toPath(),pair,epoch,target);}
        catch(Exception pending){if(SystemClock.elapsedRealtime()<registryDeadline){main.postDelayed(this::waitForTarget,500);return;}busy(false);status.setText("Watch identity check timed out. Keep Watch awake and try again.");return;}
        var arguments=new Bundle();arguments.putString("installJob",job);arguments.putString("teamId",teamIds.get(teams.getSelectedItemPosition()));
        arguments.putString("watchContextPair",pair);arguments.putString("watchContextEpoch",epoch);arguments.putString("watchContextTarget",target);
        status.setText("Preparing Apple provisioning and signing…");installing=true;cancel.setEnabled(false);
        request("watchAppSign",arguments,result->{
            if(!"SIGNED_READY".equals(result.getString("status"))){installing=false;busy(false);status.setText("App signing did not complete.\n"+result.getString("installError",result.getString("status","UNAVAILABLE"))+numericError(result));return;}
            if(!pair.equals(PluginWatchLink.currentPairing()) || !epoch.equals(String.valueOf(PluginWatchLink.readyEpoch()))){installing=false;busy(false);status.setText("Signed, but Watch reconnected during signing. Choose the IPA again to prepare a fresh install.");return;}
            startService(new Intent(this,WatchDeveloperInstallService.class).putExtra("job",job));
            status.setText("Connecting to Watch's developer installer…");cancel.setEnabled(true);details.append("\nSigned app expires: "+result.getString("appExpiresAt"));
        });
    }
    private void refreshProgress(){
        if(!installing || job==null)return;
        try {
            Path path=directory().resolve("status.bplist");if(Files.size(path)>65536)return;
            Object decoded=AppleBinaryPropertyList.decode(Files.readAllBytes(path));if(!(decoded instanceof Map<?,?> value) || !(value.get("status") instanceof String phase))return;
            String text=switch(phase){
                case "REGISTERING_WATCH"->"Registering Watch with your development team…";
                case "SIGNING_CERTIFICATE"->"Preparing your encrypted signing identity…";
                case "REGISTERING_APP"->"Registering this app identifier…";
                case "PROVISIONING_PROFILE","VERIFYING_PROFILE"->"Preparing and verifying Apple's provisioning profile…";
                case "SIGNING_APP"->"Signing the app on Android…";
                case "CONNECTING"->"Connecting to Watch's installer…";
                case "CONNECTING_DEVELOPER"->"Connecting to Watch's developer installer…";
                case "TRUST_REQUIRED"->"Unlock Watch and accept its Trust request for AWC Android. Your Watch stays paired with Android.";
                case "DEVELOPER_CONNECTED"->"Watch developer connection secured. Starting installation…";
                case "TRANSFERRING_DEVELOPER"->"Transferring the signed app to Watch…"
                        +(value.get("bytesSent") instanceof Long sent && value.get("totalBytes") instanceof Long total && total>0?" "+Math.min(100,sent*100/total)+"%":"")
                        +transferDetails(value)
                        +"\nKeep Watch nearby. Bluetooth transfers can take several minutes.";
                case "VERIFYING_INSTALL"->"Checking the installed app on Watch…";
                case "TRANSFERRING"->"Transferring app to Watch… "+value.get("bytesSent")+" / "+value.get("totalBytes")+" bytes";
                case "INSTALLING"->"Watch is installing the app…"+(value.get("installPercent") instanceof Long percent?" "+percent+"%":"");
                case "INSTALLED"->"Installed. Open the app from Watch's app list.";
                case "FAILED"->installationFailure(value);
                case "CANCELLED"->"Installation canceled.";
                default->null;
            };
            if(text!=null)status.setText(("PLACEHOLDER".equals(value.get("installStage")) && !List.of("INSTALLED","FAILED","CANCELLED").contains(phase)?"Preparing Watch's app installation…\n":"")+text);
            boolean terminal=List.of("INSTALLED","FAILED","CANCELLED").contains(phase);
            Long percent="TRANSFERRING_DEVELOPER".equals(phase) && value.get("bytesSent") instanceof Long sent && value.get("totalBytes") instanceof Long total && total>0?Math.min(100,sent*100/total):value.get("installPercent") instanceof Long nativePercent?nativePercent:null;
            progress.setVisibility(terminal?View.GONE:View.VISIBLE);progress.setIndeterminate(percent==null);if(percent!=null)progress.setProgress(percent.intValue());
            cancel.setEnabled(List.of("CONNECTING_DEVELOPER","DEVELOPER_CONNECTED","TRUST_REQUIRED","TRANSFERRING_DEVELOPER","INSTALLING","VERIFYING_INSTALL").contains(phase));
            if(terminal){finishedJob=true;installing=false;busy(false);cancel.setEnabled(false);install.setEnabled(false);}
        }catch(Exception pending){ }
    }
    private static String transferDetails(Map<?,?> value) {
        if(!(value.get("bytesSent") instanceof Long sent) || !(value.get("totalBytes") instanceof Long total))return "";
        return String.format(Locale.ROOT,"\n%.2f / %.2f MB",sent/1_000_000.0,total/1_000_000.0)
                +(value.get("bytesPerSecond") instanceof Long rate?String.format(Locale.ROOT," · %.1f KB/s",rate/1000.0):"");
    }
    private String installationFailure(Map<?,?> value) {
        Object code=value.get("code");
        if("WATCH_FREE_PROFILE_SOURCE_REJECTED".equals(code))
            return "Watch rejected this app's free provisioning profile because this installation method does not support it. Developer Mode and retrying will not resolve this error. Free-account installation needs a developer installation method that is not implemented yet.";
        if("WATCH_DEVELOPER_MODE_REQUIRED".equals(code)) {
            getSharedPreferences("watch_app_install",MODE_PRIVATE).edit().remove("developerModeReminderAcknowledgedPair").apply();
            return "Watch requires Developer Mode.\n\n"+DEVELOPER_MODE_STEPS;
        }
        if("WATCH_INSTALL_ERROR_17".equals(code)) {
            String details="";
            if(value.get("nativeError") instanceof Map<?,?> error && error.get("domain") instanceof String domain)
                details="\nDetails: "+domain+" / "+error.get("code");
            return "Watch rejected the app installation. Error 17 alone does not identify the cause."+details;
        }
        return "Installation did not complete.\n"+code;
    }
    private Path directory(){return getFilesDir().toPath().resolve("watch-app-install").resolve(job);}
    private void request(String method,Bundle args,java.util.function.Consumer<Bundle> complete){authentication.request(UUID.randomUUID().toString(),method,args,result->{if(!destroyed)complete.accept(result);});}
    private void busy(boolean value){busy=value;updateButtons();}
    private void updateButtons(){choose.setEnabled(!busy && !installing);teams.setEnabled(!busy && !installing);certificates.setEnabled(!busy && !installing && !teamIds.isEmpty());install.setEnabled(!busy && job!=null && !teamIds.isEmpty() && !installing && !finishedJob);}
    private static String numericError(Bundle result){return result.containsKey("serverCode")?" (Apple code "+result.getLong("serverCode")+")":result.containsKey("httpStatus")?" (HTTP "+result.getInt("httpStatus")+")":"";}
    @Override protected void onSaveInstanceState(Bundle state){if(!getIntent().getBooleanExtra("pickOnly",false)){state.putString("job",job);state.putBoolean("installing",installing);state.putBoolean("finishedJob",finishedJob);state.putString("details",details.getText().toString());}super.onSaveInstanceState(state);}
    @Override protected void onDestroy(){destroyed=true;main.removeCallbacksAndMessages(null);authentication.close();super.onDestroy();}
}
