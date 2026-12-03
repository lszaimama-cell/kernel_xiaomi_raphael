// SPDX-License-Identifier: GPL-2.0-only
/* DSH: AVC log spoofing (port of SukiSU Nova avc_spoof, GPL-2.0). */

#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/version.h>

#ifdef CONFIG_KPROBES
#include <linux/kprobes.h>
#endif

static u32 dsh_su_sid;
static u32 dsh_ksu_sid;
static u32 dsh_priv_app_sid;
static atomic_t dsh_avc_disable = ATOMIC_INIT(1);
static bool dsh_avc_enabled = true;
static bool dsh_avc_boot_done;

#ifdef CONFIG_KPROBES
static struct kprobe *dsh_avc_kp;

static int dsh_slow_avc_audit_pre(struct kprobe *p, struct pt_regs *regs)
{
	u32 *tsid;

	if (atomic_read(&dsh_avc_disable))
		return 0;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	tsid = (u32 *)&PT_REGS_PARM2(regs);
#else
	tsid = (u32 *)(unsigned long)regs->regs[2];
#endif

	if (!tsid)
		return 0;

	if (*tsid == dsh_su_sid || *tsid == dsh_ksu_sid) {
		pr_info_ratelimited("avc_spoof: tsid %u -> %u\n", *tsid,
				    dsh_priv_app_sid);
		*tsid = dsh_priv_app_sid;
	}
	return 0;
}
#endif

static int dsh_avc_get_sids(void)
{
	int ret;

	ret = security_secctx_to_secid("u:r:su:s0", strlen("u:r:su:s0"),
				       &dsh_su_sid);
	if (ret) {
		pr_info("avc_spoof: su SID not found (%d)\n", ret);
		return ret;
	}

	ret = security_secctx_to_secid("u:r:ksu:s0", strlen("u:r:ksu:s0"),
				       &dsh_ksu_sid);
	if (ret) {
		pr_info("avc_spoof: ksu SID not found (%d)\n", ret);
		return ret;
	}

	ret = security_secctx_to_secid("u:r:priv_app:s0:c512,c768",
				       strlen("u:r:priv_app:s0:c512,c768"),
				       &dsh_priv_app_sid);
	if (ret) {
		pr_info("avc_spoof: priv_app SID not found (%d)\n", ret);
		return ret;
	}

	pr_info("avc_spoof: sids su=%u ksu=%u priv_app=%u\n", dsh_su_sid,
		dsh_ksu_sid, dsh_priv_app_sid);
	return 0;
}

static void dsh_avc_spoof_enable(void)
{
#ifdef CONFIG_KPROBES
	if (dsh_avc_get_sids())
		return;

	if (!dsh_avc_kp) {
		struct kprobe *kp = kzalloc(sizeof(*kp), GFP_KERNEL);
		int ret;

		if (!kp)
			return;
		kp->symbol_name = "slow_avc_audit";
		kp->pre_handler = dsh_slow_avc_audit_pre;
		ret = register_kprobe(kp);
		pr_info("avc_spoof: register kprobe ret=%d\n", ret);
		if (ret) {
			kfree(kp);
			atomic_set(&dsh_avc_disable, 1);
			return;
		}
		dsh_avc_kp = kp;
	}
	atomic_set(&dsh_avc_disable, 0);
	pr_info("avc_spoof: enabled\n");
#else
	pr_warn("avc_spoof: CONFIG_KPROBES disabled\n");
#endif
}

static void dsh_avc_spoof_disable(void)
{
#ifdef CONFIG_KPROBES
	if (dsh_avc_kp) {
		unregister_kprobe(dsh_avc_kp);
		synchronize_rcu();
		kfree(dsh_avc_kp);
		dsh_avc_kp = NULL;
	}
#endif
	atomic_set(&dsh_avc_disable, 1);
	pr_info("avc_spoof: disabled\n");
}

static int dsh_avc_feature_get(u64 *value)
{
	*value = dsh_avc_enabled ? 1 : 0;
	return 0;
}

static int dsh_avc_feature_set(u64 value)
{
	bool enable = value != 0;

	dsh_avc_enabled = enable;
	if (enable)
		dsh_avc_spoof_enable();
	else
		dsh_avc_spoof_disable();
	return 0;
}

static const struct ksu_feature_handler dsh_avc_handler = {
	.feature_id = KSU_FEATURE_AVC_SPOOF,
	.name = "avc_spoof",
	.get_handler = dsh_avc_feature_get,
	.set_handler = dsh_avc_feature_set,
};

static bool dsh_avc_registered;

void __init dsh_avc_spoof_init(void)
{
	dsh_avc_registered = !ksu_register_feature_handler(&dsh_avc_handler);
	if (!dsh_avc_registered)
		pr_err("avc_spoof: register feature failed\n");
}

void dsh_avc_spoof_late_init(void)
{
	dsh_avc_boot_done = true;
	if (dsh_avc_enabled)
		dsh_avc_spoof_enable();
}
