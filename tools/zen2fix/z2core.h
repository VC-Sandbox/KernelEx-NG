#ifndef Z2CORE_H
#define Z2CORE_H
enum { Z2_OK = 0, Z2_NOTPE, Z2_UNKNOWN, Z2_PATCHED, Z2_NOSPACE };
struct z2info {
    int pre, post;                 /* signatures found */
    int patched;                   /* marker present */
    int sites;                     /* sites patched */
    unsigned long cave_need, cave_free;
    unsigned long site_va[16], cave_va[16];
};
int z2_status(unsigned char *b, unsigned long len, struct z2info *inf);
int z2_patch(unsigned char *b, unsigned long len, struct z2info *inf);
#endif
