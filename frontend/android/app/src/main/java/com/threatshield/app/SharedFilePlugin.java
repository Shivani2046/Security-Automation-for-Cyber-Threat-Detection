package com.threatshield.app;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/** Bridge that lets the web app pick up a file shared to ThreatShield. */
@CapacitorPlugin(name = "SharedFile")
public class SharedFilePlugin extends Plugin {

    @PluginMethod
    public void take(PluginCall call) {
        JSObject r = new JSObject();
        if (MainActivity.pendingName != null) {
            r.put("name", MainActivity.pendingName);
            if (MainActivity.pendingType != null) r.put("type", MainActivity.pendingType);
            if (MainActivity.pendingData != null) r.put("data", MainActivity.pendingData);
            if (MainActivity.pendingError != null) r.put("error", MainActivity.pendingError);
        }
        MainActivity.pendingName = null;
        MainActivity.pendingType = null;
        MainActivity.pendingData = null;
        MainActivity.pendingError = null;
        call.resolve(r);
    }

    public void notifyShared() {
        notifyListeners("sharedFile", new JSObject());
    }
}
