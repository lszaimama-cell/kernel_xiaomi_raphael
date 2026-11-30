#include <linux/version.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/namei.h>
#include <linux/susfs.h>

/* DSH: SUSFS command entry, called from the prctl syscall path. */
extern bool ksu_uid_is_manager(uid_t uid);

static bool susfs_prctl_allowed(void)
{
	uid_t uid = current_uid().val;

	if (uid == 0)
		return true;

	return ksu_uid_is_manager(uid);
}

int susfs_handle_prctl(int option, unsigned long arg2, unsigned long arg3,
		       unsigned long arg4, unsigned long arg5)
{
	(void)option;
	(void)arg4;

	if (susfs_prctl_allowed()) {
		int error = 0;
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
		if (arg2 == CMD_SUSFS_ADD_SUS_PATH) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_path))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_PATH -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_PATH -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_path((struct st_susfs_sus_path __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_PATH -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_PATH
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
		if (arg2 == CMD_SUSFS_ADD_SUS_MOUNT) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_mount))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MOUNT -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MOUNT -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_mount((struct st_susfs_sus_mount __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_MOUNT -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
		if (arg2 == CMD_SUSFS_ADD_SUS_KSTAT) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_kstat))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_KSTAT -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_KSTAT -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_kstat((struct st_susfs_sus_kstat __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_KSTAT -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
		if (arg2 == CMD_SUSFS_UPDATE_SUS_KSTAT) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_kstat))) {
				pr_err("susfs: CMD_SUSFS_UPDATE_SUS_KSTAT -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_UPDATE_SUS_KSTAT -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_update_sus_kstat((struct st_susfs_sus_kstat __user*)arg3);
			pr_info("susfs: CMD_SUSFS_UPDATE_SUS_KSTAT -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
		if (arg2 == CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_kstat))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_kstat((struct st_susfs_sus_kstat __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
        }
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
#ifdef CONFIG_KSU_SUSFS_SUS_MAPS
		if (arg2 == CMD_SUSFS_ADD_SUS_MAPS) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_maps))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MAPS -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MAPS -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_maps((struct st_susfs_sus_maps __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_MAPS -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
		if (arg2 == CMD_SUSFS_UPDATE_SUS_MAPS) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_maps))) {
				pr_err("susfs: CMD_SUSFS_UPDATE_SUS_MAPS -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_UPDATE_SUS_MAPS -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_update_sus_maps((struct st_susfs_sus_maps __user*)arg3);
			pr_info("susfs: CMD_SUSFS_UPDATE_SUS_MAPS -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
		if (arg2 == CMD_SUSFS_ADD_SUS_MAPS_STATICALLY) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_maps))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MAPS_STATICALLY -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MAPS_STATICALLY -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_maps((struct st_susfs_sus_maps __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_MAPS_STATICALLY -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_MAPS
#ifdef CONFIG_KSU_SUSFS_SUS_PROC_FD_LINK
		if (arg2 == CMD_SUSFS_ADD_SUS_PROC_FD_LINK) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_proc_fd_link))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_PROC_FD_LINK -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_PROC_FD_LINK -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_proc_fd_link((struct st_susfs_sus_proc_fd_link __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_PROC_FD_LINK -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_PROC_FD_LINK
#ifdef CONFIG_KSU_SUSFS_SUS_MEMFD
		if (arg2 == CMD_SUSFS_ADD_SUS_MEMFD) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_sus_memfd))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MEMFD -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_SUS_MEMFD -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_sus_memfd((struct st_susfs_sus_memfd __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_SUS_MEMFD -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SUS_MEMFD
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
		if (arg2 == CMD_SUSFS_ADD_TRY_UMOUNT) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_try_umount))) {
				pr_err("susfs: CMD_SUSFS_ADD_TRY_UMOUNT -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_ADD_TRY_UMOUNT -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_add_try_umount((struct st_susfs_try_umount __user*)arg3);
			pr_info("susfs: CMD_SUSFS_ADD_TRY_UMOUNT -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
		if (arg2 == CMD_SUSFS_SET_UNAME) {
			if (!access_ok(VERIFY_WRITE, (void __user*)arg3, sizeof(struct st_susfs_uname))) {
				pr_err("susfs: CMD_SUSFS_SET_UNAME -> arg3 is not accessible\n");
				return 1;
			}
			if (!access_ok(VERIFY_WRITE, (void __user*)arg5, sizeof(error))) {
				pr_err("susfs: CMD_SUSFS_SET_UNAME -> arg5 is not accessible\n");
				return 1;
			}
			error = susfs_set_uname((struct st_susfs_uname __user*)arg3);
			pr_info("susfs: CMD_SUSFS_SET_UNAME -> ret: %d\n", error);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
		if (arg2 == CMD_SUSFS_ENABLE_LOG) {
			if (arg3 != 0 && arg3 != 1) {
				pr_err("susfs: CMD_SUSFS_ENABLE_LOG -> arg3 can only be 0 or 1\n");
				return 1;
			}
			susfs_set_log(arg3);
			copy_to_user((void __user*)arg5, &error, sizeof(error));
			return 1;
		}
#endif //#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	}
	return 0;
}
