#ifndef SF_CORE_H
#define SF_CORE_H

#include "winmini.h"

#define SF_MAX_NODES 32
#define SF_MAX_CONFS 784
#define SF_MAX_NA 1024
#define SF_MAX_NA_PROFILES 32
#define SF_PATH_CAP 260
#define SF_REPORT_CAP (1024u * 1024u)
#define SF_NA_RAW_CAP 1024
#define SF_NA_DESC_CAP 1024
#define SF_NA_TAG_CAP 128

#define SF_SFTOSS_MAX_LINKS 16
#define SF_SFTOSS_MAX_AREAS 256
#define SF_SFTOSS_MAX_ZONES 32
#define SF_SFTOSS_MAX_PRESERVED 128
#define SF_SFTOSS_RAW_LINE_CAP 512

#pragma pack(push, 1)
typedef struct {
    SHORT MSec;
    BYTE NetMailConf;
    BYTE MDesc_len; CHAR MDesc[40];
    BYTE MEqual, PublicMsgConf, AllowDelete, PackUnReceived;
    WORD DaysOld;
    BYTE DelOldThdMsg;
    WORD NoOfLines;
    BYTE ReadOnly;
    SHORT PrivSec[5];
    BYTE Extra[46];
    BYTE AllowNetRoute, MarkAsSent;
    BYTE NetIDName_len; CHAR NetIDName[15];
} MsgSystem;

typedef struct {
    BYTE MDate_len; CHAR MDate[17];
    BYTE FromWho_len; CHAR FromWho[30];
    BYTE ToWho_len; CHAR ToWho[30];
    BYTE OrgTo_len; CHAR OrgTo[30];
    BYTE Subject_len; CHAR Subject[40];
    BYTE NetMail, MsgSent, PurgeWhenSent, ThreadMsg, ThreadStart,
         Private, Deleted, Received;
    WORD Where;
    WORD NumberofRecords;
    SHORT Conference;
    LONG MsgNumber;
    LONG OrgMsgNumber;
    BYTE FireNetReserved[41];
    BYTE NetRoute_len; CHAR NetRoute[16];
    BYTE Extra[24];
} MessagePtr;

typedef struct {
    LONG FromWhoCRC, ToWhoCRC, MsgNumber, OrgMsgNumber;
} MessageIdx;
#pragma pack(pop)

typedef char sf_assert_msgsystem[(sizeof(MsgSystem) == 128) ? 1 : -1];
typedef char sf_assert_msgptr[(sizeof(MessagePtr) == 256) ? 1 : -1];
typedef char sf_assert_msgidx[(sizeof(MessageIdx) == 16) ? 1 : -1];

typedef struct {
    char data[SF_REPORT_CAP];
    DWORD len;
    BOOL truncated;
} StrBuf;

typedef struct {
    int conf_no;
    char desc[41];
    char tag[16];
    SHORT access_sec;
    SHORT entry_sec;
    BYTE netmail;
    BYTE access_equal;
    BYTE public_only;
    BYTE allow_delete;
    BYTE pack_unreceived;
    WORD days_old;
    BYTE del_old_thread;
    WORD max_lines;
    BYTE read_only;
    BYTE allow_route;
    BYTE mark_sent;
    SHORT priv[5];
    BYTE raw[128];
} SfConference;

typedef struct {
    BOOL exists_ptr, exists_idx, exists_dat, exists_lmr, exists_sig;
    DWORD ptr_size, idx_size, dat_size, lmr_size, sig_size;
    DWORD ptr_records, idx_records, dat_records;
    DWORD active_count, deleted_count;
    DWORD danger_count, warn_count, normal_root_count;
    BOOL fatal;
    char status[96];
} SfMsgStats;

typedef enum {
    SF_NA_PARSER_AUTO = 0,
    SF_NA_PARSER_WHITESPACE = 1,
    SF_NA_PARSER_DELIMITER = 2,
    SF_NA_PARSER_FIXED_COLUMN = 3
} SfNaParserType;

typedef struct {
    char id[40];
    char display_name[48];
    SfNaParserType parser;
    int description_column; /* 1-based; fixed-column profiles only */
    char delimiter[16];
    char filename_aliases[192];
    char tag_prefixes[128];
    char tag_suffixes[128];
    char comment_prefixes[64];
    char strip_prefixes[128];
    BOOL generic;
} SfNaProfile;

typedef struct {
    DWORD source_line;
    char raw_line[SF_NA_RAW_CAP];
    char tag[SF_NA_TAG_CAP];
    char original[SF_NA_DESC_CAP];
    char cleaned[SF_NA_DESC_CAP];
    char proposed[41];
    int proposed_conf;
    BOOL duplicate_existing;
    BOOL duplicate_file;
    BOOL tag_too_long;
    BOOL description_shortened;
    BOOL ambiguous;
    BOOL empty_description;
    BOOL user_edited;
    BOOL error;
    BOOL needs_approval;
    char parse_method[32];
    char status[96];
} SfNaEntry;


typedef enum {
    SF_SFTOSS_FORMAT_NONE = 0,
    SF_SFTOSS_FORMAT_LEGACY = 1,
    SF_SFTOSS_FORMAT_MULTI_LINK = 2
} SfSftossFormat;

typedef struct {
    WORD zone, net, node, point;
    BOOL valid;
} SfFtnAddress;

typedef struct {
    WORD first_zone, last_zone;
    DWORD source_line;
} SfSftossZoneRange;

typedef struct {
    char name[32];
    char address[32];
    char hub[32];
    char outdir[SF_PATH_CAP];
    SfFtnAddress address_value;
    SfFtnAddress hub_value;
    BOOL has_address, has_hub, has_outdir;
    BOOL password_set;
    DWORD header_line, address_line, hub_line, outdir_line, password_line;
    int zone_count;
    SfSftossZoneRange zones[SF_SFTOSS_MAX_ZONES];
    int area_count;
    char areas[SF_SFTOSS_MAX_AREAS][16];
    DWORD area_lines[SF_SFTOSS_MAX_AREAS];
} SfSftossLink;

typedef struct {
    DWORD source_line;
    BYTE kind; /* 1=comment, 2=unknown directive */
    char raw[SF_SFTOSS_RAW_LINE_CAP];
} SfSftossPreservedLine;

typedef struct {
    SfSftossFormat format;
    char inbound[SF_PATH_CAP];
    char confdir[SF_PATH_CAP];
    char workdir[SF_PATH_CAP];
    char msgdir[SF_PATH_CAP];
    char system[64];
    char processed_dir[SF_PATH_CAP];
    BOOL has_inbound, has_confdir, has_workdir, workdir_derived;
    BOOL has_msgdir, has_system, has_keep_processed, keep_processed;
    BOOL has_processed_dir;
    DWORD inbound_line, confdir_line, workdir_line, msgdir_line;
    DWORD system_line, keep_processed_line, processed_dir_line;
    int link_count;
    SfSftossLink links[SF_SFTOSS_MAX_LINKS];
    int preserved_count;
    SfSftossPreservedLine preserved[SF_SFTOSS_MAX_PRESERVED];
    DWORD comment_count, blank_count, unknown_count;
    int warning_count, error_count;
} SfSftossConfig;

typedef struct {
    char tag[16];
    char desc[41];
} SfWriteArea;

typedef struct {
    SHORT access_sec;
    SHORT entry_sec;
    BYTE access_equal;
    BYTE public_only;
    BYTE netmail;
    BYTE allow_route;
    WORD max_lines;
    WORD days_old;
    BYTE allow_delete;
    BYTE pack_unreceived;
    BYTE del_old_thread;
    SHORT priv[5];
} SfWriteSettings;

typedef struct {
    int count;
    int error_count;
    int approval_count;
    int ready_count;
    int profile_index;
    DWORD total_lines;
    DWORD comment_count;
    DWORD blank_count;
    DWORD ignored_count;
    char profile_id[40];
    char profile_name[48];
    char parser_name[32];
    char detection[80];
    char network_name[48];
    SfNaEntry entries[SF_MAX_NA];
} SfNaPreview;

void *memcpy(void *dst, const void *src, SIZE_T n);
void *memset(void *dst, int c, SIZE_T n);
SIZE_T strlen(const char *s);
int strcmp(const char *a, const char *b);
int memcmp(const void *a, const void *b, SIZE_T n);
int sf_stricmp(const char *a, const char *b);
char *sf_strcpy(char *dst, DWORD cap, const char *src);
char *sf_strcat(char *dst, DWORD cap, const char *src);
void sf_trim(char *s);
void sf_upper(char *s);
BOOL sf_startswith_i(const char *s, const char *prefix);

void sb_init(StrBuf *b);
void sb_add(StrBuf *b, const char *s);
void sb_ch(StrBuf *b, char c);
void sb_u32(StrBuf *b, DWORD v);
void sb_i32(StrBuf *b, LONG v);
void sb_hex8(StrBuf *b, BYTE v);
void sb_hex32(StrBuf *b, DWORD v);
void sb_line(StrBuf *b, const char *s);

BOOL sf_path_join(char *out, DWORD cap, const char *base, const char *leaf);
BOOL sf_file_exists(const char *path);
BOOL sf_dir_exists(const char *path);
BOOL sf_path_is_separate(const char *candidate, const char *active);
BOOL sf_create_dir(const char *path, StrBuf *err);
BOOL sf_copy_file_new(const char *src, const char *dst, StrBuf *err);
BOOL sf_tree_stats(const char *root, ULONGLONG *bytes, DWORD *files, DWORD *dirs, StrBuf *err);
BOOL sf_copy_tree(const char *src_root, const char *dst_root, DWORD *files_copied, ULONGLONG *bytes_copied, StrBuf *err);
BOOL sf_get_free_space(const char *path, ULONGLONG *free_bytes, StrBuf *err);
BOOL sf_write_binary_new(const char *path, const BYTE *data, DWORD len, StrBuf *err);
BOOL sf_write_binary_replace(const char *path, const BYTE *data, DWORD len, StrBuf *err);
BOOL sf_file_matches_bytes(const char *path, const BYTE *data, DWORD len, StrBuf *err);
BOOL sf_file_exclusive_writable(const char *path, StrBuf *err);
BOOL sf_delete_file_if_exists(const char *path, StrBuf *err);
BOOL sf_any_message_files(const char *msgdir, int conf_no, char *found, DWORD found_cap);
BOOL sf_make_transaction_dir(const char *backup_root, char *out, DWORD cap, StrBuf *err);
BOOL sf_read_file(const char *path, BYTE **data, DWORD *size, DWORD max_size, StrBuf *err);
BOOL sf_write_text_file(const char *path, const char *text, DWORD len, BOOL append, StrBuf *err);
void sf_free(void *p);

BOOL sf_parse_mconf(const BYTE *data, DWORD size, SfConference *out, int *count, StrBuf *err);
BOOL sf_build_appended_mconf(const BYTE *base, DWORD base_size, const SfConference *template_conf,
                               const SfWriteSettings *settings, const SfWriteArea *areas, int area_count,
                               BYTE **out, DWORD *out_size, StrBuf *report, StrBuf *err);
void sf_decode_conference(const MsgSystem *m, int conf_no, SfConference *out);
void sf_hex_record(const SfConference *c, StrBuf *out);
BOOL sf_validate_msgbase(const char *msgdir, const SfConference *confs, int conf_count,
                         SfMsgStats *stats, StrBuf *report, BOOL *has_missing);

BOOL sf_na_load_profiles(const char *profile_path, SfNaProfile *profiles, int max_profiles,
                         int *profile_count, StrBuf *report);
const char *sf_na_parser_name(SfNaParserType parser);
BOOL sf_parse_na(const char *path, const SfConference *confs, int conf_count,
                 const SfNaProfile *profiles, int profile_count, int requested_profile,
                 const char *network_name, SfNaPreview *preview,
                 StrBuf *report, StrBuf *err);
BOOL sf_na_edit_proposed(SfNaPreview *preview, int index, const char *new_name,
                         StrBuf *err);

BOOL sf_parse_sftoss_cfg(const char *path, SfSftossConfig *cfg,
                          StrBuf *report, StrBuf *err);
void sf_sftoss_cfg_summary(const SfSftossConfig *cfg, const char *path,
                           StrBuf *out);
BOOL sf_read_sftoss_cfg(const char *path, char *confdir, DWORD confcap,
                        char *msgdir, DWORD msgcap, char *workdir, DWORD workcap,
                        StrBuf *err);
BOOL sf_process_running(const char *exe_name);

void sha256_bytes(const BYTE *data, DWORD len, BYTE out[32]);
void sha256_hex(const BYTE hash[32], char out[65]);

#endif
