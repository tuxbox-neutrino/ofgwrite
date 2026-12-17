#include <sys/stat.h>
#include <stdio.h>

extern struct stat kernel_file_stat;
extern struct stat rootfs_file_stat;

extern char kernel_device_arg[1000];
extern char rootfs_device_arg[1000];
extern char kernel_device[1000];
extern char rootfs_device[1000];
extern char rootfs_sub_dir[1000];

extern int found_kernel_device;
extern int found_rootfs_device;
extern int user_kernel;
extern int user_rootfs;
extern int rootsubdir_check;
extern int multiboot_partition;
extern char current_rootfs_device[1000];
extern char current_kernel_device[1000];
extern char current_rootfs_sub_dir[1000];
extern char ubi_fs_name[1000];
extern char ubi_loop_device[1000];
extern int loop_mtd_device;
extern char nfi_filename[1000];
extern char nfi_path[1000];

void handle_busybox_fatal_error();

enum InitSystemEnum
{
	INIT_SYSVINIT, INIT_SYSTEMD
};

enum RootfsTypeEnum
{
	UNKNOWN, UBIFS, JFFS2, EXT4, EXT3
};

enum FlashModeTypeEnum
{
	FLASH_MODE_UNKNOWN, MTD, TARBZ2, TARBZ2_MTD, UBI_LOOP_SUBDIR, TARXZ_UBI, DREAM_KERNEL_A
};
// TARBZ2, TARBZ2_MTD is also used for xz compressed rootfs

extern enum FlashModeTypeEnum kernel_flash_mode;
extern enum FlashModeTypeEnum rootfs_flash_mode;

enum ImageTypeEnum
{
	IMAGE_UNKNOWN, UBI, TAR_BASED, TAR_UBI
};

extern enum ImageTypeEnum image_type;

void my_printf(const char *format, ...);
void my_fprintf(FILE* stream, const char *format, ...);

/* After an error or success: what follows the countdown of fb_wait(). */
enum fb_after
{
	FB_NONE, FB_REBOOT, FB_CLOSE
};

int set_step(char*);
void set_step_without_incr(char* str);
void set_step_progress(int percent);
void set_info_text(char* str);
void show_error(const char* message, const char* advice, enum fb_after after, int seconds);
void show_success(const char* message, enum fb_after after, int seconds);
void fb_wait(int seconds);
void set_dim(int on);
void set_checking(int on);
void set_language(const char* lang);
void init_progress_tracking(int steps);
int init_framebuffer(int steps);
void close_framebuffer();
int show_main_window(int alone, const char* version);

/* Stable exit codes (contract: docs/ONLINE-FLASH-CONCEPT.md) */
#define OFG_EXIT_SUCCESS             0
#define OFG_EXIT_GENERIC_FAILURE     1
#define OFG_EXIT_INVALID_INPUT       2
#define OFG_EXIT_PREFLIGHT_FAIL      3
#define OFG_EXIT_WRITE_FAILURE       4
#define OFG_EXIT_INTEGRITY_FAIL      5
#define OFG_EXIT_ACTIVE_SLOT_BLOCKED 6
/* 127 = missing binary, handled by the shell */

/* Data-driven device detection (cascade priorities 2 and 3) */
int detect_via_profile_conf(void);
int detect_via_partlabel(void);
extern char profile_conf_path[1000];

/* Pre-flash injection into target rootfs */
int inject_backup(const char *tarball, const char *target_rootfs);
int inject_restore_runtime(const char *helper, const char *service,
			   const char *target_rootfs);
int inject_marker(const char *marker_json, const char *target_rootfs);
int apply_keep_last(int keep_n, const char *target_rootfs);

/* New CLI flags */
extern int allow_active_slot;
extern char inject_backup_path[1000];
extern char inject_marker_path[1000];
extern char inject_restore_helper_path[1000];
extern char inject_restore_service_path[1000];
extern int keep_last_n;
extern int machine_progress;
extern int no_framebuffer;

/* Emit machine-readable progress line on stderr when --machine-progress is
   active. Format: "PROGRESS step=N/M percent=P stage=<name>" */
void emit_machine_progress(int step, int total_steps, int percent,
                           const char *stage);

/* Persistent diagnostic log: writes to /dev/kmsg AND
 * /oldroot_remount/ofgwrite-trace.log (userdata top-level, survives reboot
 * and rootfs-wipe). Implemented in flash_ext4.c. */
void flash_diag_log(const char *fmt, ...);

int flash_ext4_kernel(char* device, char* filename, off_t kernel_file_size, int quiet, int no_write);
int flash_unpack_rootfs(char* filename, int quiet, int no_write);
/* After kernel_flash succeeds, caller invokes this to finally delete the
 * retained old rootfs backup (e.g. linuxrootfsN.old). See flash_ext4.c. */
void flash_unpack_rootfs_cleanup_backup(void);
/* For the busybox fatal-error handler: whether this process runs the rootfs
 * extraction (and is not tar's decompressor child), putting the old rootfs
 * back after a failed extraction, and whether that happened. */
int flash_unpack_rootfs_owns_extraction(void);
int flash_unpack_rootfs_restore_backup(void);
int flash_unpack_rootfs_restored(void);
int flash_ubi_jffs2_kernel(char* device, char* filename, int quiet, int no_write);
int flash_ubi_jffs2_rootfs(char* device, char* filename, enum RootfsTypeEnum rootfs_type, int quiet, int no_write);
int flash_erase_main(int argc, char **argv);
int nandwrite_main(int argc, char **argv);
int ubiformat_main(int argc, char **argv);
int ubidetach_main(int argc, char **argv);
int ubiattach_main(int argc, char **argv);
int flashcp_main(int argc, char **argv);
int cp_main(int argc, char **argv);
int losetup_main(int argc, char **argv);
