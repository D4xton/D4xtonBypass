package com.d4xton.bypass;

import android.content.Context;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.card.MaterialCardView;

import java.util.ArrayList;
import java.util.List;

final class AppListAdapter extends RecyclerView.Adapter<AppListAdapter.ViewHolder> {
    interface OnAppClickListener {
        void onAppClick(AppEntry app);
    }

    private final Context context;
    private final OnAppClickListener listener;
    private final List<AppEntry> items = new ArrayList<>();
    private String selectedPackage;

    AppListAdapter(Context context, OnAppClickListener listener) {
        this.context = context;
        this.listener = listener;
        setHasStableIds(true);
    }

    void setItems(List<AppEntry> newItems) {
        items.clear();
        if (newItems != null) items.addAll(newItems);
        notifyDataSetChanged();
    }

    void setSelectedPackage(String pkg) {
        if (pkg == null ? selectedPackage == null : pkg.equals(selectedPackage)) return;
        selectedPackage = pkg;
        notifyDataSetChanged();
    }

    @Override
    public long getItemId(int position) {
        return items.get(position).packageName.hashCode();
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    @NonNull
    @Override
    public ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_app, parent, false);
        return new ViewHolder(v);
    }

    @Override
    public void onBindViewHolder(@NonNull ViewHolder holder, int position) {
        AppEntry app = items.get(position);
        boolean selected = app.packageName.equals(selectedPackage);

        holder.card.setStrokeColor(ContextCompat.getColor(context,
                selected ? R.color.accent_violet : R.color.card_stroke));
        holder.card.setStrokeWidth(dp(selected ? 2f : 1f));
        holder.card.setCardBackgroundColor(ContextCompat.getColor(context,
                selected ? R.color.bg_surface_selected : R.color.bg_surface));
        holder.card.setAlpha(selected ? 1f : 0.94f);

        if (app.icon != null) {
            holder.icon.setImageDrawable(app.icon);
        } else {
            holder.icon.setImageResource(R.drawable.ic_default_app);
        }
        holder.label.setText(app.label);
        holder.pkg.setText(app.packageName);
        holder.gtagBadge.setVisibility(app.gtagLikely ? View.VISIBLE : View.GONE);

        boolean isProtected = app.protectedFlag;
        holder.protectedPill.setVisibility(isProtected ? View.VISIBLE : View.GONE);
        if (isProtected) {
            holder.protectedPill.setText(app.protectedPid > 0
                    ? context.getString(R.string.protected_pid, app.protectedPid)
                    : context.getString(R.string.protected_short));
        }

        holder.radio.setImageResource(selected ? R.drawable.ic_radio_on : R.drawable.ic_radio_off);
        holder.radio.setContentDescription(context.getString(
                selected ? R.string.selected_app_cd : R.string.select_app_cd, app.label));
        holder.card.setContentDescription(app.label + ", " + app.packageName + ", "
                + (selected ? context.getString(R.string.selected_app_cd) : context.getString(R.string.select_app_plain_cd)));
        holder.card.setOnClickListener(v -> {
            if (listener != null) listener.onAppClick(app);
        });
    }

    private int dp(float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static final class ViewHolder extends RecyclerView.ViewHolder {
        final MaterialCardView card;
        final ImageView icon;
        final TextView label;
        final TextView pkg;
        final TextView gtagBadge;
        final TextView protectedPill;
        final ImageView radio;

        ViewHolder(@NonNull View itemView) {
            super(itemView);
            card = (MaterialCardView) itemView;
            icon = itemView.findViewById(R.id.appIcon);
            label = itemView.findViewById(R.id.appName);
            pkg = itemView.findViewById(R.id.appPackage);
            gtagBadge = itemView.findViewById(R.id.gtagBadge);
            protectedPill = itemView.findViewById(R.id.protectedPill);
            radio = itemView.findViewById(R.id.appRadio);
        }
    }
}
