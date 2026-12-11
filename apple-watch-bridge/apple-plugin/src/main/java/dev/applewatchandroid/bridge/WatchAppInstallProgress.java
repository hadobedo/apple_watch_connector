package dev.applewatchandroid.bridge;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Retained, pair-scoped progress. Only explicitly public fields leave the job directory. */
final class WatchAppInstallProgress {
    static final List<String> TERMINAL=List.of("INSTALLED","FAILED","CANCELLED");
    /** Grace for a status written just before its worker reports itself as running. */
    static final long ABANDONED_AFTER_MS=15_000;
    static final String INTERRUPTED="INSTALL_INTERRUPTED";
    static boolean terminal(String phase){return phase!=null && TERMINAL.contains(phase);}
    /**
     * A non-terminal (or unknown) status with no live signing/install worker behind it: the process that owned
     * the job died, or signing finished after nobody was left to install. Such a job will never progress.
     */
    static boolean abandoned(Map<?,?> status,boolean workerActive,long now) {
        if(workerActive || status!=null && status.get("status") instanceof String phase && terminal(phase))return false;
        return status==null || !(status.get("updatedAt") instanceof Long updated) || Math.abs(now-updated)>ABANDONED_AFTER_MS;
    }
    /** Marks an abandoned job failed so screens recover and its artifacts are released. */
    static void interrupt(Path directory){WatchAppSigningJobs.status(directory,"FAILED",INTERRUPTED);}
    static void select(Path files,UUID job,String pair,String name) throws IOException {
        Path directory=files.resolve("watch-app-install");Files.createDirectories(directory);
        Path temp=Files.createTempFile(directory,"current-",".bplist");
        Files.write(temp,AppleBinaryPropertyList.encode(Map.of("job",job.toString(),"pair",pair,"name",name)));
        Files.move(temp,directory.resolve("current.bplist"),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
    }
    static UUID currentJob(Path files,String pair) {
        try {
            var value=selection(files,pair);if(!(value.get("job") instanceof String id))return null;
            UUID job=UUID.fromString(id);return job.toString().equals(id)?job:null;
        }catch(Exception unavailable){return null;}
    }
    /** Like {@link #read(Path,String)}, but first fails an abandoned current job; see {@link #abandoned}. */
    static Map<String,Object> read(Path files,String pair,boolean workerActive,long now) {
        UUID job=currentJob(files,pair);
        if(job!=null) {
            Path directory=files.resolve("watch-app-install").resolve(job.toString());
            if(Files.isDirectory(directory) && abandoned(status(directory),workerActive,now))interrupt(directory);
        }
        return read(files,pair);
    }
    static Map<String,Object> read(Path files,String pair) {
        try {
            var selected=selection(files,pair);
            if(!(selected.get("job") instanceof String id) || !UUID.fromString(id).toString().equals(id))return Map.of();
            var source=plist(files.resolve("watch-app-install").resolve(id).resolve("status.bplist"),65536);
            if(!(source.get("status") instanceof String phase) || !phase.matches("[A-Z_]{1,64}"))return Map.of();
            var result=new LinkedHashMap<String,Object>();result.put("status",phase);
            result.put("installJob",id);
            if(source.get("code") instanceof String code && code.matches("[A-Z_0-9-]{1,80}"))result.put("code",code);
            if(source.get("serverCode") instanceof Long code)result.put("serverCode",code);
            if(selected.get("name") instanceof String name) {
                String label=name.replaceAll("[\\p{Cntrl}]","");result.put("appName",label.substring(0,Math.min(label.length(),128)));
            }
            for(String key:List.of("bytesSent","totalBytes","bytesPerSecond","transferElapsedMs","installPercent","updatedAt"))
                if(source.get(key) instanceof Long value && value>=0)result.put(key,value);
            return result;
        }catch(Exception unavailable){return Map.of();}
    }
    static Map<String,Object> transfer(long sent,long total,long elapsedMs) {
        var result=new LinkedHashMap<String,Object>();result.put("status","TRANSFERRING_DEVELOPER");
        result.put("bytesSent",sent);result.put("totalBytes",total);result.put("transferElapsedMs",elapsedMs);
        if(elapsedMs>=2000)result.put("bytesPerSecond",sent*1000/elapsedMs);
        return result;
    }
    static Map<String,Object> installation(Map<?,?> nativeProgress) {
        var result=new LinkedHashMap<String,Object>();result.put("status","INSTALLING");
        if(nativeProgress.get("PercentComplete") instanceof Number number) {
            double percent=number.doubleValue();
            if(Double.isFinite(percent) && percent>=0 && percent<=100)result.put("installPercent",(long)percent);
        }
        return result;
    }
    /** The selected job regardless of Watch, for cleanup. */
    static UUID selectedJob(Path files) {
        try {
            var selected=plist(files.resolve("watch-app-install/current.bplist"),4096);
            if(!(selected.get("job") instanceof String id))return null;
            UUID job=UUID.fromString(id);return job.toString().equals(id)?job:null;
        }catch(Exception unavailable){return null;}
    }
    /** A job's raw status, or null when it has none or it is unreadable. */
    static Map<?,?> status(Path directory) {
        try{return plist(directory.resolve("status.bplist"),65536);}catch(Exception unavailable){return null;}
    }
    private static Map<?,?> selection(Path files,String pair) throws IOException {
        var selected=plist(files.resolve("watch-app-install/current.bplist"),4096);
        if(pair==null || !pair.equals(selected.get("pair")))throw new IOException("Different Watch");
        return selected;
    }
    private static Map<?,?> plist(Path path,int maximum) throws IOException {
        if(Files.size(path)>maximum)throw new IOException("Invalid progress size");
        Object decoded=AppleBinaryPropertyList.decodeBounded(Files.readAllBytes(path),maximum);
        if(!(decoded instanceof Map<?,?> value))throw new IOException("Invalid progress");return value;
    }
}
