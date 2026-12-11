package dev.applewatchandroid.bridge;

import android.content.Context;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Collectors;

/** Frees IPA, bundle and archive copies once a job no longer needs them. Never touches the current in-progress job. */
final class WatchAppJobCleanup {
    /** An imported IPA nobody has signed yet; long enough for a review screen left open. */
    static final long UNSIGNED_IMPORT_RETENTION_MS=6*60*60*1000L;
    /** A job that is not current and has not reported progress for this long is not running. */
    static final long ABANDONED_JOB_RETENTION_MS=60*60*1000L;
    /** Developer service requests expire after 10 minutes. */
    static final long SERVICE_RETENTION_MS=15*60*1000L;
    private static final ExecutorService SWEEPER=Executors.newSingleThreadExecutor();
    private WatchAppJobCleanup(){}

    /** Background sweep for service and process start. {@code keep} may be null. */
    static void sweepAsync(Context context,UUID keep) {
        Path files=context.getApplicationContext().getFilesDir().toPath();
        SWEEPER.execute(()->{
            long now=System.currentTimeMillis();
            sweepJobs(files,keep,UNSIGNED_IMPORT_RETENTION_MS,now);
            if(!WatchDeveloperInstaller.active())sweepServices(files,now);
        });
    }

    /** Keeps only the status a progress screen reads once a job is finished. */
    static void releaseArtifacts(Path directory) {
        try(var entries=Files.list(directory)) {
            for(Path entry:entries.collect(Collectors.toList())) {
                String name=entry.getFileName().toString();
                if(name.equals("status.bplist") || name.startsWith("status-"))continue;
                remove(entry);
            }
        }catch(IOException | UncheckedIOException ignored){ }
    }

    /**
     * Removes jobs that are neither {@code keep} nor current: finished ones at once, never-signed imports older
     * than {@code unsignedRetention}, and silent non-terminal ones after {@link #ABANDONED_JOB_RETENTION_MS}.
     * A finished current job keeps only its status.
     */
    static void sweepJobs(Path files,UUID keep,long unsignedRetention,long now) {
        Path root=files.resolve("watch-app-install");
        if(!Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS))return;
        UUID current=WatchAppInstallProgress.selectedJob(files);
        try(var entries=Files.list(root)) {
            for(Path entry:entries.collect(Collectors.toList())) {
                String name=entry.getFileName().toString();
                if(!Files.isDirectory(entry,LinkOption.NOFOLLOW_LINKS)) {
                    if(name.startsWith("current-") && now-newest(entry)>ABANDONED_JOB_RETENTION_MS)remove(entry);
                    continue;
                }
                UUID id=uuid(name);
                if(id==null || id.equals(keep))continue;
                Map<?,?> status=WatchAppInstallProgress.status(entry);
                String phase=status!=null && status.get("status") instanceof String value?value:null;
                boolean terminal=WatchAppInstallProgress.terminal(phase);
                if(id.equals(current)){if(terminal)releaseArtifacts(entry);continue;}
                long updated=status!=null && status.get("updatedAt") instanceof Long value?value:newest(entry);
                if(terminal || now-updated>(phase==null?unsignedRetention:ABANDONED_JOB_RETENTION_MS))remove(entry);
            }
        }catch(IOException | UncheckedIOException ignored){ }
    }

    /** Removes expired developer service request directories. Call only while no installer is running. */
    static void sweepServices(Path files,long now) {
        Path root=files.resolve("watch-developer-services");
        if(!Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS))return;
        try(var entries=Files.list(root)) {
            for(Path entry:entries.collect(Collectors.toList()))
                if(uuid(entry.getFileName().toString())!=null && now-newest(entry)>SERVICE_RETENTION_MS)remove(entry);
        }catch(IOException | UncheckedIOException ignored){ }
    }

    private static UUID uuid(String name) {
        try{UUID id=UUID.fromString(name);return id.toString().equals(name)?id:null;}catch(IllegalArgumentException invalid){return null;}
    }
    /** Latest modification of a path or its direct children. */
    private static long newest(Path path) {
        long latest=0;
        try {
            latest=Files.getLastModifiedTime(path,LinkOption.NOFOLLOW_LINKS).toMillis();
            if(Files.isDirectory(path,LinkOption.NOFOLLOW_LINKS))try(var children=Files.list(path)) {
                for(Path child:children.collect(Collectors.toList()))
                    latest=Math.max(latest,Files.getLastModifiedTime(child,LinkOption.NOFOLLOW_LINKS).toMillis());
            }
        }catch(IOException | UncheckedIOException ignored){ }
        return latest;
    }
    static void remove(Path path) {
        try(var entries=Files.walk(path)) {
            for(Path entry:entries.sorted(Comparator.reverseOrder()).collect(Collectors.toList()))Files.deleteIfExists(entry);
        }catch(IOException | UncheckedIOException ignored){ }
    }
}
