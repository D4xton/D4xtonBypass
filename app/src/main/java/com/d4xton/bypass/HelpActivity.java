package com.d4xton.bypass;

import android.graphics.Typeface;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class HelpActivity extends AppCompatActivity {
    private LinearLayout content;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_help);

        content = findViewById(R.id.helpContent);
        ImageButton back = findViewById(R.id.btnBack);
        back.setOnClickListener(v -> getOnBackPressedDispatcher().onBackPressed());

        buildContent();
    }

    private void buildContent() {
        addIntroCard();

        addSection(getString(R.string.help_need_title));
        addBody(getString(R.string.help_need_body));
        addBullet(getString(R.string.help_need_1));
        addBullet(getString(R.string.help_need_2));
        addBullet(getString(R.string.help_need_3));

        addSection(getString(R.string.help_server_title));
        addStep(1, getString(R.string.help_server_step_1));
        addCode(getString(R.string.help_server_commands));
        addStep(2, getString(R.string.help_server_step_2));
        addCode(getString(R.string.help_server_start));
        addStep(3, getString(R.string.help_server_step_3));
        addNote(getString(R.string.help_server_note));

        addSection(getString(R.string.help_use_title));
        addStep(1, getString(R.string.help_use_step_1));
        addStep(2, getString(R.string.help_use_step_2));
        addStep(3, getString(R.string.help_use_step_3));
        addStep(4, getString(R.string.help_use_step_4));
        addStep(5, getString(R.string.help_use_step_5));
        addNote(getString(R.string.help_use_note));

        addSection(getString(R.string.help_hides_title));
        addBody(getString(R.string.help_hides_body));
        addBullet(getString(R.string.help_hides_1));
        addBullet(getString(R.string.help_hides_2));
        addBullet(getString(R.string.help_hides_3));
        addBullet(getString(R.string.help_hides_4));
        addBullet(getString(R.string.help_hides_5));

        addSection(getString(R.string.help_safety_title));
        addBody(getString(R.string.help_safety_body));
        addBullet(getString(R.string.help_safety_1));
        addBullet(getString(R.string.help_safety_2));
        addBullet(getString(R.string.help_safety_3));
        addBullet(getString(R.string.help_safety_4));

        addSection(getString(R.string.help_trouble_title));
        addTrouble(getString(R.string.help_trouble_1_title), getString(R.string.help_trouble_1_body));
        addTrouble(getString(R.string.help_trouble_2_title), getString(R.string.help_trouble_2_body));
        addTrouble(getString(R.string.help_trouble_3_title), getString(R.string.help_trouble_3_body));
        addTrouble(getString(R.string.help_trouble_4_title), getString(R.string.help_trouble_4_body));
        addTrouble(getString(R.string.help_trouble_5_title), getString(R.string.help_trouble_5_body));

        addSection(getString(R.string.help_limits_title));
        addBody(getString(R.string.help_limits_body));

        addSection(getString(R.string.help_license_title));
        addBody(getString(R.string.help_license_body));
        MaterialButton licenseButton = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        licenseButton.setText(R.string.help_license_button);
        licenseButton.setAllCaps(false);
        licenseButton.setCornerRadius(dp(12));
        licenseButton.setOnClickListener(v -> showLicenses());
        LinearLayout.LayoutParams licenseLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        licenseLp.topMargin = dp(6);
        content.addView(licenseButton, licenseLp);

        TextView footer = new TextView(this);
        footer.setText(getString(R.string.help_footer, BuildConfig.VERSION_NAME, BuildConfig.FRIDA_VERSION));
        footer.setTextColor(ContextCompat.getColor(this, R.color.text_muted));
        footer.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        footer.setGravity(Gravity.CENTER_HORIZONTAL);
        footer.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams footerLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        footerLp.topMargin = dp(24);
        footerLp.bottomMargin = dp(8);
        content.addView(footer, footerLp);
    }

    private void addIntroCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_hero);
        card.setPadding(dp(18), dp(16), dp(18), dp(16));

        TextView eyebrow = new TextView(this);
        eyebrow.setText(R.string.help_intro_eyebrow);
        eyebrow.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan_soft));
        eyebrow.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        eyebrow.setLetterSpacing(0.16f);
        eyebrow.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        card.addView(eyebrow);

        TextView title = new TextView(this);
        title.setText(R.string.help_intro_title);
        title.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21);
        title.setTypeface(Typeface.create("sans-serif-black", Typeface.NORMAL));
        title.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = dp(6);
        card.addView(title, titleLp);

        TextView body = new TextView(this);
        body.setText(R.string.help_intro_body);
        body.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
        body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        body.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams bodyLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        bodyLp.topMargin = dp(8);
        card.addView(body, bodyLp);

        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(4);
        content.addView(card, cardLp);
    }

    private void addSection(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan_soft));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setLetterSpacing(0.14f);
        view.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        view.setAllCaps(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(24);
        lp.bottomMargin = dp(8);
        content.addView(view, lp);
    }

    private void addBody(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(2);
        content.addView(view, lp);
    }

    private void addBullet(String text) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(7);
        rowLp.leftMargin = dp(2);

        TextView dot = new TextView(this);
        dot.setText("•");
        dot.setTextColor(ContextCompat.getColor(this, R.color.accent_violet));
        dot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(16),
                LinearLayout.LayoutParams.WRAP_CONTENT);
        row.addView(dot, dotLp);

        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setLineSpacing(dp(3), 1f);
        row.addView(view, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        content.addView(row, rowLp);
    }

    private void addTrouble(String title, String body) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundResource(R.drawable.bg_card);
        box.setPadding(dp(14), dp(12), dp(14), dp(12));

        TextView titleView = new TextView(this);
        titleView.setText(title);
        titleView.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        titleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        box.addView(titleView);

        TextView bodyView = new TextView(this);
        bodyView.setText(body);
        bodyView.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
        bodyView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        bodyView.setLineSpacing(dp(3), 1f);
        LinearLayout.LayoutParams bodyLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        bodyLp.topMargin = dp(4);
        box.addView(bodyView, bodyLp);

        LinearLayout.LayoutParams boxLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        boxLp.topMargin = dp(8);
        content.addView(box, boxLp);
    }

    private void addStep(int number, String text) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(8);

        TextView badge = new TextView(this);
        badge.setText(String.valueOf(number));
        badge.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan_soft));
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        badge.setGravity(Gravity.CENTER);
        badge.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        badge.setBackgroundResource(R.drawable.bg_step_badge);
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(dp(24), dp(24));
        row.addView(badge, badgeLp);

        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setLineSpacing(dp(3), 1f);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        textLp.leftMargin = dp(10);
        row.addView(view, textLp);
        content.addView(row, rowLp);
    }

    private void addCode(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan_soft));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setTypeface(Typeface.MONOSPACE, Typeface.NORMAL);
        view.setLineSpacing(dp(3), 1f);
        view.setTextIsSelectable(true);
        view.setBackgroundResource(R.drawable.bg_code);
        view.setPadding(dp(12), dp(12), dp(12), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        lp.bottomMargin = dp(2);
        content.addView(view, lp);
    }

    private void addNote(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(ContextCompat.getColor(this, R.color.text_muted));
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        view.setLineSpacing(dp(3), 1f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        content.addView(view, lp);
    }

    private void showLicenses() {
        StringBuilder sb = new StringBuilder();
        String[] assets = {
                "licenses/THIRD_PARTY_NOTICES.txt",
                "licenses/FRIDA_COPYING.txt",
                "licenses/FRIDA_JAVA_BRIDGE_COPYING.txt",
                "licenses/APACHE-2.0.txt"
        };
        for (String name : assets) {
            String text = readAsset(name);
            if (text != null) {
                if (sb.length() > 0) sb.append("\n\n");
                sb.append(text);
            }
        }
        if (sb.length() == 0) {
            sb.append(getString(R.string.help_license_missing));
        }
        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.help_license_dialog_title)
                .setMessage(sb.toString())
                .setPositiveButton(R.string.action_close, null)
                .create();
        dialog.show();
    }

    private String readAsset(String name) {
        try (InputStream in = getAssets().open(name)) {
            int n;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            while ((n = in.read(buffer)) > 0) {
                out.write(buffer, 0, n);
                if (out.size() > 512 * 1024) break;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
