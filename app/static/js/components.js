/**
 * Suslink UI Components
 */

const UI = {
    renderStatCard(label, value, type) {
        const glowColors = {
            phishing: 'rgba(239, 68, 68, 0.2)',
            suspicious: 'rgba(245, 158, 11, 0.2)',
            safe: 'rgba(34, 197, 94, 0.2)',
            total: 'rgba(124, 58, 237, 0.2)'
        };
        const textColors = {
            phishing: 'text-red-400',
            suspicious: 'text-amber-400',
            safe: 'text-emerald-400',
            total: 'text-purple-400'
        };
        
        return `
            <div class="glass p-6 flex flex-col gap-2 relative overflow-hidden group">
                <div class="absolute -right-4 -top-4 w-24 h-24 rounded-full blur-3xl opacity-20 transition-all duration-500 group-hover:scale-150" 
                     style="background: ${glowColors[type] || glowColors.total}"></div>
                <span class="text-[10px] font-bold uppercase tracking-[0.2em] text-slate-400 z-10">${label}</span>
                <span class="text-4xl font-bold ${textColors[type] || 'text-white'} z-10 tracking-tight">${value}</span>
                <div class="w-full h-1 bg-white/5 rounded-full mt-2 overflow-hidden z-10">
                    <div class="h-full transition-all duration-1000" style="width: 70%; background: ${glowColors[type] || glowColors.total}"></div>
                </div>
            </div>
        `;
    },

    renderScanRow(email) {
        const statusConfig = {
            PHISHING: { class: 'badge-danger', icon: 'gpp_maybe', label: 'Phishing' },
            SUSPICIOUS: { class: 'badge-warning', icon: 'info', label: 'Suspicious' },
            SAFE: { class: 'badge-safe', icon: 'verified_user', label: 'Safe' }
        };

        const config = statusConfig[email.result] || statusConfig.SAFE;
        const score = Math.round(email.combined_score * 100);

        return `
            <tr class="group cursor-pointer animate-fade-in" onclick="viewDetails('${btoa(unescape(encodeURIComponent(JSON.stringify(email))))}')">
                <td class="px-6 py-4">
                    <div class="flex items-center gap-3">
                        <div class="w-10 h-10 rounded-xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400 font-bold group-hover:bg-purple-500/20 transition-all">
                            <span class="material-symbols-outlined text-xl">${config.icon}</span>
                        </div>
                        <div class="flex flex-col">
                            <span class="text-sm font-semibold text-slate-200 truncate max-w-[200px] group-hover:text-white transition-colors">${email.sender}</span>
                            <span class="text-[10px] text-slate-500 font-medium">${email.time}</span>
                        </div>
                    </div>
                </td>
                <td class="px-6 py-4">
                    <span class="text-xs text-slate-400 truncate max-w-[300px] block font-medium group-hover:text-slate-300 transition-colors">${email.subject}</span>
                </td>
                <td class="px-6 py-4">
                    <div class="flex items-center gap-3">
                        <div class="flex-1 h-1.5 bg-white/5 rounded-full overflow-hidden min-w-[100px]">
                            <div class="h-full bg-gradient-to-r from-purple-600 to-purple-400 shadow-[0_0_10px_rgba(124,58,237,0.5)]" style="width: ${score}%"></div>
                        </div>
                        <span class="text-xs font-bold text-slate-300">${score}%</span>
                    </div>
                </td>
                <td class="px-6 py-4 text-right">
                    <span class="badge ${config.class}">${config.label}</span>
                </td>
            </tr>
        `;
    },

    renderReasoning(reasons) {
        if (!reasons || reasons.length === 0) return '<p class="text-xs text-slate-500 italic">No specific anomalies detected by AI engine.</p>';
        return reasons.map(r => `
            <div class="flex items-start gap-3 p-3 rounded-xl bg-white/5 border border-white/5 hover:bg-white/10 transition-colors group">
                <div class="w-6 h-6 rounded-lg bg-purple-500/10 flex items-center justify-center flex-shrink-0 group-hover:bg-purple-500/20 transition-all">
                    <span class="material-symbols-outlined text-xs text-purple-400">psychology</span>
                </div>
                <span class="text-xs text-slate-300 font-medium leading-relaxed">${r}</span>
            </div>
        `).join('');
    }
};

