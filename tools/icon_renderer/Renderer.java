package app.flux.iconrenderer;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.util.DisplayMetrics;
import java.io.File;
import java.io.FileOutputStream;

/** Render an archive's own resources without installing it or loading its code. */
public final class Renderer extends Instrumentation {
    private static final int EDGE = 256;
    private Bundle arguments;

    @Override public void onCreate(Bundle extras) {
        super.onCreate(extras);
        arguments = extras;
        start();
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            Context context = getTargetContext();
            File archive = context.getFileStreamPath("release.apk");
            PackageManager packages = context.getPackageManager();
            PackageInfo info = packages.getPackageArchiveInfo(archive.getPath(), PackageManager.GET_ACTIVITIES);
            if (info == null || !info.packageName.equals(arguments.getString("package"))) {
                throw new IllegalArgumentException("Android rejected the archive identity");
            }
            info.applicationInfo.sourceDir = archive.getPath();
            info.applicationInfo.publicSourceDir = archive.getPath();
            int icon = info.applicationInfo.icon;
            String launcher = arguments.getString("launcher");
            if (launcher != null) {
                boolean found = false;
                if (info.activities != null) {
                    for (ActivityInfo activity : info.activities) {
                        if (activity.name.equals(launcher)) {
                            if (activity.icon != 0) icon = activity.icon;
                            found = true;
                            break;
                        }
                    }
                }
                if (!found) throw new IllegalArgumentException("Launcher activity missing from archive");
            }
            Resources resources = packages.getResourcesForApplication(info.applicationInfo);
            Resources.Theme theme = resources.newTheme();
            if (info.applicationInfo.theme != 0) theme.applyStyle(info.applicationInfo.theme, true);
            Drawable drawable = icon == 0 ? packages.getDefaultActivityIcon()
                    : resources.getDrawableForDensity(icon, DisplayMetrics.DENSITY_XXXHIGH, theme);
            Bitmap result = render(drawable);
            try (FileOutputStream out = context.openFileOutput("icon.png", Context.MODE_PRIVATE)) {
                if (!result.compress(Bitmap.CompressFormat.PNG, 100, out)) {
                    throw new IllegalStateException("PNG encoding failed");
                }
            }
            finish(Activity.RESULT_OK, report);
        } catch (Exception ex) {
            report.putString("error", ex.toString());
            finish(Activity.RESULT_CANCELED, report);
        }
    }

    private static Bitmap render(Drawable drawable) {
        // Draw the APK's complete drawable, including its own adaptive layers and insets.
        if (drawable instanceof BitmapDrawable) ((BitmapDrawable) drawable).setFilterBitmap(true);
        int width = drawable.getIntrinsicWidth();
        int height = drawable.getIntrinsicHeight();
        if (width <= 0 || height <= 0) width = height = EDGE;
        double scale = EDGE / (double) Math.max(width, height);
        width = Math.max(1, (int) Math.round(width * scale));
        height = Math.max(1, (int) Math.round(height * scale));
        Bitmap target = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
        drawable.setBounds(0, 0, width, height);
        drawable.draw(new Canvas(target));
        return target;
    }
}
