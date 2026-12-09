package com.threatshield.app;

import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.util.Base64;

import com.getcapacitor.BridgeActivity;
import com.getcapacitor.PluginHandle;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * Receives files from other apps ("Open with ThreatShield" / "Share").
 * The file is only READ into memory and handed to the scanner. It is never executed.
 */
public class MainActivity extends BridgeActivity {
    static final long MAX_BYTES = 32L * 1024 * 1024;
    static String pendingName, pendingType, pendingData, pendingError;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(SharedFilePlugin.class);
        super.onCreate(savedInstanceState);
        readSharedFile(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (readSharedFile(intent)) {
            PluginHandle handle = getBridge().getPlugin("SharedFile");
            if (handle != null) {
                ((SharedFilePlugin) handle.getInstance()).notifyShared();
            }
        }
    }

    private boolean readSharedFile(Intent intent) {
        if (intent == null) return false;
        String action = intent.getAction();
        Uri uri = null;
        if (Intent.ACTION_VIEW.equals(action)) {
            uri = intent.getData();
        } else if (Intent.ACTION_SEND.equals(action)) {
            uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
        }
        if (uri == null) return false;
        intent.setAction(null); // handle each intent only once

        pendingName = displayName(uri);
        pendingType = getContentResolver().getType(uri);
        pendingData = null;
        pendingError = null;
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new Exception("no data");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            long total = 0;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > MAX_BYTES) {
                    pendingError = "File is larger than 32 MB and can't be scanned.";
                    return true;
                }
                out.write(buf, 0, n);
            }
            pendingData = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP);
        } catch (Exception e) {
            pendingError = "Could not read the file: " + e.getMessage();
        }
        return true;
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null) return n;
            }
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last != null ? last : "shared_file";
    }
}
