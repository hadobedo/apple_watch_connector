package dev.applewatchandroid.bridge;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Retained, pair-scoped progress. Only explicitly public fields leave the job directory. */
final class WatchAppInstallProgress {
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
