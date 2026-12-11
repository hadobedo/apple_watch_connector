package dev.applewatchandroid.bridge;

import android.app.Activity;
import dev.applewatchandroid.bridge.appleplugin.R;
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
    private String job;
    private boolean busy,destroyed,installing,finishedJob;
    private final Runnable poll=new Runnable(){@Override public void run(){if(destroyed)return;refreshProgress();main.postDelayed(this,750);}};
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        authentication=new AppleAuthenticationBroker(this);
        if(getIntent().getBooleanExtra("pickOnly",false)) {
            if(saved==null)startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),1);
            return;
        }
        setTitle(R.string.watch_app_install_title);
        var layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);
        int inset=(int)(20*getResources().getDisplayMetrics().density);
        layout.setPadding(inset,inset,inset,inset);
        var title=new TextView(this);title.setText(R.string.watch_app_install_title);
        title.setTextAppearance(android.R.style.TextAppearance_Material_Headline);layout.addView(title);
        var explanation=new TextView(this);explanation.setText(R.string.watch_app_install_explanation);
        explanation.setPadding(0,inset/2,0,inset);layout.addView(explanation);
        status=new TextView(this);layout.addView(status);
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setMax(100);progress.setVisibility(View.GONE);layout.addView(progress);
        teams=new Spinner(this);layout.addView(teams);
        certificates=new Button(this);certificates.setText(R.string.watch_app_review_certificates);layout.addView(certificates);
        certificates.setOnClickListener(view->reviewCertificates());
        details=new TextView(this);details.setPadding(0,inset/2,0,inset/2);layout.addView(details);
        choose=new Button(this);choose.setText(R.string.watch_app_choose_ipa);layout.addView(choose);
        choose.setOnClickListener(view->{var intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);startActivityForResult(intent,1);});
        install=new Button(this);install.setText(R.string.watch_app_sign_install);layout.addView(install);install.setEnabled(false);install.setOnClickListener(view->begin());
        cancel=new Button(this);cancel.setText(R.string.watch_app_cancel_installation);layout.addView(cancel);cancel.setEnabled(false);cancel.setOnClickListener(view->{if(job!=null)try{Files.write(directory().resolve("cancel"),new byte[0]);status.setText(R.string.watch_app_canceling);}catch(Exception ignored){ }});
        var close=new Button(this);close.setText(R.string.watch_app_close);layout.addView(close);close.setOnClickListener(view->finish());
        var scroll=new ScrollView(this);scroll.addView(layout);setContentView(scroll);
        scroll.setOnApplyWindowInsetsListener((view,insets)->{
            var safe=insets.getInsets(android.view.WindowInsets.Type.systemBars()|android.view.WindowInsets.Type.displayCutout()|android.view.WindowInsets.Type.ime());
            view.setPadding(safe.left,safe.top,safe.right,safe.bottom);return insets;
        });scroll.requestApplyInsets();
        if(saved!=null){job=saved.getString("job");installing=saved.getBoolean("installing");finishedJob=saved.getBoolean("finishedJob");details.setText(saved.getString("details",""));}
        else {
            String selectedPair=PluginWatchLink.currentPairing();
            UUID current=WatchAppInstallProgress.currentJob(getFilesDir().toPath(),selectedPair);
            if(current!=null){job=current.toString();installing=true;details.setText(String.valueOf(WatchAppInstallProgress.read(getFilesDir().toPath(),selectedPair).getOrDefault("appName",getString(R.string.watch_app_default_name))));}
        }
        WatchAppJobCleanup.sweepAsync(this,job==null?null:UUID.fromString(job));
        loadTeams();poll.run();
    }
    private void reviewCertificates(){
        if(busy || teamIds.isEmpty())return;
        String team=teamIds.get(teams.getSelectedItemPosition());var arguments=new Bundle();arguments.putString("teamId",team);
        busy(true);status.setText(R.string.watch_app_reading_certificates);
        request("watchAppCertificates",arguments,result->{
            busy(false);
            try {
                if(!"CERTIFICATES_READY".equals(result.getString("status")))throw new IllegalStateException();
                var values=new org.json.JSONArray(result.getString("developerCertificates"));
                if(values.length()==0){status.setText(R.string.watch_app_no_certificates);return;}
                String[] labels=new String[values.length()];
                for(int i=0;i<values.length();i++){var value=values.getJSONObject(i);labels[i]=getString(R.string.watch_app_certificate_label,value.getString("name"),value.getString("serialSuffix"),value.getString("expires"));}
                new android.app.AlertDialog.Builder(this).setTitle(R.string.watch_app_certificates_title)
                    .setItems(labels,(dialog,index)->{
                        try {
                            var value=values.getJSONObject(index);String ref=value.getString("ref"),name=value.getString("name");
                            new android.app.AlertDialog.Builder(this).setTitle(getString(R.string.watch_app_revoke_title,name))
                                .setMessage(R.string.watch_app_revoke_message)
                                .setNegativeButton(R.string.watch_app_keep_certificate,null).setPositiveButton(R.string.watch_app_revoke_certificate,(confirmation,which)->{
                                    var selected=new Bundle();selected.putString("teamId",team);selected.putString("certificateRef",ref);busy(true);status.setText(R.string.watch_app_revoking);
                                    request("watchAppRevokeCertificate",selected,reply->{busy(false);status.setText("CERTIFICATE_REVOKED".equals(reply.getString("status"))?getString(R.string.watch_app_revoked):getString(R.string.watch_app_revoke_failed,reply.getString("status","UNAVAILABLE"),numericError(reply)));});
                                }).show();
                        }catch(org.json.JSONException unavailable){status.setText(R.string.watch_app_certificate_changed);}
                    }).setNegativeButton(R.string.watch_app_close,null).show();
                status.setText(R.string.watch_app_certificate_limit_hint);
            }catch(Exception unavailable){status.setText(getString(R.string.watch_app_certificates_failed,result.getString("status","UNAVAILABLE"),numericError(result)));}
        });
    }
    private void loadTeams(){
        busy(true);if(job==null)status.setText(R.string.watch_app_reading_teams);
        request("appleAuthDeveloperTeams",new Bundle(),result->{
            busy(false);teamIds.clear();var labels=new ArrayList<String>();
            try {
                if(!"DEVELOPER_TEAMS_READY".equals(result.getString("status")))throw new IllegalStateException();
                var values=new org.json.JSONArray(result.getString("developerTeams"));
                for(int i=0;i<values.length();i++){var value=values.getJSONObject(i);teamIds.add(value.getString("id"));labels.add(value.getString("name")+" ("+value.getString("id")+")");}
                teams.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));
                if(job==null)status.setText(R.string.watch_app_choose_app_then_team);
            }catch(Exception unavailable){if(job==null)status.setText(getString(R.string.watch_app_teams_unavailable,result.getString("status","UNAVAILABLE"),numericError(result)));}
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
        busy(true);installing=false;finishedJob=false;job=null;progress.setVisibility(View.GONE);status.setText(R.string.watch_app_checking_ipa);
        Bundle arguments=new Bundle();arguments.putString("contentUri",data.getData().toString());
        request("watchAppImport",arguments,reply->{busy(false);
            if(!"APP_READY_FOR_SIGNING".equals(reply.getString("status"))){status.setText(getString(R.string.watch_app_import_failed,reply.getString("installError",reply.getString("status","UNAVAILABLE"))));return;}
            job=reply.getString("installJob");details.setText(getString(R.string.watch_app_details,reply.getString("appName"),reply.getString("bundleIdentifier"),reply.getString("minimumWatchOs")));
            status.setText(R.string.watch_app_ready_to_sign);updateButtons();
        });
    }
    private void begin(){
        if(busy || job==null || teamIds.isEmpty())return;
        String pair=PluginWatchLink.currentPairing();
        if(pair==null || PluginWatchLink.readyEpoch()==null){status.setText(R.string.watch_app_connect_watch);return;}
        if(!pair.equals(getSharedPreferences("watch_app_install",MODE_PRIVATE).getString("developerModeReminderAcknowledgedPair",null))) {
            new android.app.AlertDialog.Builder(this).setTitle(R.string.watch_app_developer_mode_title)
                .setMessage(getString(R.string.watch_app_developer_mode_message,getString(R.string.watch_app_developer_mode_steps)))
                .setNegativeButton(R.string.watch_app_not_yet,null).setPositiveButton(R.string.watch_app_enabled_it,(dialog,which)->{
                    getSharedPreferences("watch_app_install",MODE_PRIVATE).edit().putString("developerModeReminderAcknowledgedPair",pair).apply();begin();
                }).show();return;
        }
        // The service checks the Watch identity, signs, then installs. It outlives this screen, so rotation or
        // closing it cannot strand a signed job; progress comes back through the job's status file.
        boolean queued;
        try{queued=WatchDeveloperInstallService.queueSigning(this,UUID.fromString(job),teamIds.get(teams.getSelectedItemPosition()));}
        catch(IllegalArgumentException | IllegalStateException unavailable){status.setText(R.string.watch_app_start_failed);return;}
        if(!queued){status.setText(R.string.watch_app_another_running);return;}
        installing=true;cancel.setEnabled(false);updateButtons();status.setText(R.string.watch_app_phase_checking_watch);
    }
    private void refreshProgress(){
        if(!installing || job==null)return;
        try {
            Map<?,?> value=WatchAppInstallProgress.status(directory());
            // Signing or installing died with its process (or signed with nobody left to install): fail it so this
            // screen recovers and the user can choose the IPA again.
            if(WatchAppInstallProgress.abandoned(value,WatchDeveloperInstallService.active(),System.currentTimeMillis())) {
                WatchAppInstallProgress.interrupt(directory());value=Map.of("status","FAILED","code",WatchAppInstallProgress.INTERRUPTED);
            }
            if(value==null || !(value.get("status") instanceof String phase))return;
            String text=switch(phase){
                case "CHECKING_WATCH"->getString(R.string.watch_app_phase_checking_watch);
                case "SIGNED_READY"->getString(R.string.watch_app_phase_signed_ready);
                case "REGISTERING_WATCH"->getString(R.string.watch_app_phase_registering_watch);
                case "SIGNING_CERTIFICATE"->getString(R.string.watch_app_phase_signing_certificate);
                case "REGISTERING_APP"->getString(R.string.watch_app_phase_registering_app);
                case "PROVISIONING_PROFILE","VERIFYING_PROFILE"->getString(R.string.watch_app_phase_provisioning);
                case "SIGNING_APP"->getString(R.string.watch_app_phase_signing_app);
                case "CONNECTING"->getString(R.string.watch_app_phase_connecting);
                case "CONNECTING_DEVELOPER"->getString(R.string.watch_app_phase_connecting_developer);
                case "TRUST_REQUIRED"->getString(R.string.watch_app_phase_trust_required);
                case "DEVELOPER_CONNECTED"->getString(R.string.watch_app_phase_developer_connected);
                case "TRANSFERRING_DEVELOPER"->getString(R.string.watch_app_phase_transferring_developer)
                        +(value.get("bytesSent") instanceof Long sent && value.get("totalBytes") instanceof Long total && total>0?" "+getString(R.string.watch_app_percent,Math.min(100,sent*100/total)):"")
                        +transferDetails(value)
                        +"\n"+getString(R.string.watch_app_transfer_keep_nearby);
                case "VERIFYING_INSTALL"->getString(R.string.watch_app_phase_verifying_install);
                case "TRANSFERRING"->getString(R.string.watch_app_phase_transferring,String.valueOf(value.get("bytesSent")),String.valueOf(value.get("totalBytes")));
                case "INSTALLING"->getString(R.string.watch_app_phase_installing)+(value.get("installPercent") instanceof Long percent?" "+getString(R.string.watch_app_percent,percent):"");
                case "INSTALLED"->getString(R.string.watch_app_phase_installed);
                case "FAILED"->installationFailure(value);
                case "CANCELLED"->getString(R.string.watch_app_phase_cancelled);
                default->null;
            };
            if(text!=null)status.setText(("PLACEHOLDER".equals(value.get("installStage")) && !List.of("INSTALLED","FAILED","CANCELLED").contains(phase)?getString(R.string.watch_app_phase_preparing)+"\n":"")+text);
            boolean terminal=WatchAppInstallProgress.terminal(phase);
            Long percent="TRANSFERRING_DEVELOPER".equals(phase) && value.get("bytesSent") instanceof Long sent && value.get("totalBytes") instanceof Long total && total>0?Math.min(100,sent*100/total):value.get("installPercent") instanceof Long nativePercent?nativePercent:null;
            progress.setVisibility(terminal?View.GONE:View.VISIBLE);progress.setIndeterminate(percent==null);if(percent!=null)progress.setProgress(percent.intValue());
            cancel.setEnabled(List.of("CONNECTING_DEVELOPER","DEVELOPER_CONNECTED","TRUST_REQUIRED","TRANSFERRING_DEVELOPER","INSTALLING","VERIFYING_INSTALL").contains(phase));
            if(terminal){finishedJob=true;installing=false;busy(false);cancel.setEnabled(false);install.setEnabled(false);}
        }catch(Exception pending){ }
    }
    private String transferDetails(Map<?,?> value) {
        if(!(value.get("bytesSent") instanceof Long sent) || !(value.get("totalBytes") instanceof Long total))return "";
        return "\n"+getString(R.string.watch_app_transfer_megabytes,String.format(Locale.ROOT,"%.2f",sent/1_000_000.0),String.format(Locale.ROOT,"%.2f",total/1_000_000.0))
                +(value.get("bytesPerSecond") instanceof Long rate?" · "+getString(R.string.watch_app_transfer_rate,String.format(Locale.ROOT,"%.1f",rate/1000.0)):"");
    }
    private String installationFailure(Map<?,?> value) {
        Object code=value.get("code");
        if(WatchAppInstallProgress.INTERRUPTED.equals(code))
            return getString(R.string.watch_app_failure_interrupted);
        if("WATCH_FREE_PROFILE_SOURCE_REJECTED".equals(code))
            return getString(R.string.watch_app_failure_free_profile);
        if("WATCH_DEVELOPER_MODE_REQUIRED".equals(code)) {
            getSharedPreferences("watch_app_install",MODE_PRIVATE).edit().remove("developerModeReminderAcknowledgedPair").apply();
            return getString(R.string.watch_app_failure_developer_mode,getString(R.string.watch_app_developer_mode_steps));
        }
        if("WATCH_INSTALL_ERROR_17".equals(code)) {
            String details="";
            if(value.get("nativeError") instanceof Map<?,?> error && error.get("domain") instanceof String domain)
                details="\n"+getString(R.string.watch_app_failure_details,domain,String.valueOf(error.get("code")));
            return getString(R.string.watch_app_failure_error_17)+details;
        }
        if(value.get("serverCode") instanceof Long apple) {
            if(apple==7460L)return getString(R.string.watch_app_failure_certificate_limit);
            return getString(R.string.watch_app_failure_signing,String.valueOf(code),apple);
        }
        return getString(R.string.watch_app_failure_generic,String.valueOf(code));
    }
    private Path directory(){return getFilesDir().toPath().resolve("watch-app-install").resolve(job);}
    private void request(String method,Bundle args,java.util.function.Consumer<Bundle> complete){authentication.request(UUID.randomUUID().toString(),method,args,result->{if(!destroyed)complete.accept(result);});}
    private void busy(boolean value){busy=value;updateButtons();}
    private void updateButtons(){choose.setEnabled(!busy && !installing);teams.setEnabled(!busy && !installing);certificates.setEnabled(!busy && !installing && !teamIds.isEmpty());install.setEnabled(!busy && job!=null && !teamIds.isEmpty() && !installing && !finishedJob);}
    private String numericError(Bundle result){return result.containsKey("serverCode")?" ("+getString(R.string.watch_app_apple_code,result.getLong("serverCode"))+")":result.containsKey("httpStatus")?" ("+getString(R.string.watch_app_http_status,result.getInt("httpStatus"))+")":"";}
    @Override protected void onSaveInstanceState(Bundle state){if(!getIntent().getBooleanExtra("pickOnly",false)){state.putString("job",job);state.putBoolean("installing",installing);state.putBoolean("finishedJob",finishedJob);state.putString("details",details.getText().toString());}super.onSaveInstanceState(state);}
    @Override protected void onDestroy(){destroyed=true;main.removeCallbacksAndMessages(null);authentication.close();super.onDestroy();}
}
