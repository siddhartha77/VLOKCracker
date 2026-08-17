/*
	12-digit new-style Mac serial numbers
	
	Currently setup for Ankh 3
	
	Usage: vlok-cracker-12 FactoryCode WeekStart WeekEnd

	Update years in main() for different key spaces.
	For different VLOK games, update PKEY_HASH, cipher in sncheck(), and snAndGameID in main().
*/

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "utils/intel-aes.h"
#include "utils/murmur.h"
#include "utils/sha256.h"

#define SN_LEN		12
#define GAMEID_LEN	16
#define PKEY_LEN	48
#define AES_ROUNDS	14
#define PKEY_HASH	0x5B925F19	/* Ankh 3 */
#define MURMUR_KEY	0xfeeff00f

#define YEAR_COUNT 			3ULL
#define MODEL_COUNT 		874ULL
#define ALPHA_LEN			36ULL
#define WEEK_LEN			27ULL
#define TOTAL_CANDIDATES 	(YEAR_COUNT * WEEK_LEN * ALPHA_LEN * ALPHA_LEN * ALPHA_LEN * ALPHA_LEN * MODEL_COUNT)

static inline int sncheck(unsigned char *snAndGameID) {
    __attribute__((aligned(16))) uint8_t key[240];
    __attribute__((aligned(16))) uint8_t plaintext[PKEY_LEN];

	/* Update this encrypted private key based on the licence file */
    __attribute__((aligned(16))) uint8_t cipher[PKEY_LEN] = {
        0x81,0xB4,0x0D,0xF7,0xA1,0xE9,0x15,0x45,0x15,0xEB,0xE5,0x4C,
        0xED,0x86,0x9F,0x4F,0xAF,0x37,0x77,0x10,0xF7,0xAA,0x69,0xD7,
        0x91,0xF1,0x21,0x92,0xDD,0xD8,0xA4,0x62,0x48,0x20,0x67,0xD8,
        0xFE,0xFE,0xF0,0x1C,0x2B,0x68,0x69,0x29,0x03,0xEA,0xD6,0xCD,
    };

	SHA256_CTX  ctx;
    unsigned char sha256Hash[SHA256_BLOCK_SIZE];
    unsigned int murmurHash;

	sha256_init(&ctx);
    sha256_update(&ctx, snAndGameID, GAMEID_LEN + SN_LEN);
    sha256_final(&ctx, sha256Hash);
    AES_256_Key_Expansion(sha256Hash, key);
    AES_256_InvKey_Expansion(key);
    AES_ECB_decrypt(cipher,plaintext,PKEY_LEN,key,AES_ROUNDS);
    murmurHash = murmurHash2WithKey(plaintext, PKEY_LEN, MURMUR_KEY);

    return murmurHash == PKEY_HASH;
}

static inline void update(unsigned char *buffer, size_t buffer_count, unsigned long long counter) {
	static unsigned long long updateCounter = 0;
	
	printf("\r%d%% ", (++updateCounter * counter) / TOTAL_CANDIDATES);
	for (int i = 0 ; i < buffer_count ; ++i) printf("%c", buffer[i]);
	fflush(stdout);
}

static inline void success(const void *buffer, size_t size, size_t count) {
	FILE				*f;
	
	printf("\n");
	for (int i = 0 ; i < count ; ++i) printf("%c", ((char *)buffer)[i]);
	printf("\n");
	
	while (!(f = fopen("output.txt", "a")));
	fwrite(buffer, size, count, f);
	fprintf(f, "\n");
	fclose(f);
}

int main(int argc, char **argv) {
    const char years[YEAR_COUNT] = {
        'D','F','G'
    };
	
	const char *models[MODEL_COUNT] = {
		"AY5W","DC2D","DC40","DC5G","DC6Y","DC79","DC7C","DCV9","DCVC","DD6H","DD6K","DD6L","DD6N","DD6Y","DDHM","DDHN","DDJF","DDJT","DDJV","DDJW","DDJX","DDJY","DDK0","DDK1","DDK2","DDK3",
		"DDK4","DDQ9","DDVN","DF8V","DF8X","DF8Y","DF91","DF92","DF93","DFDK","DH2G","DH2H","DH2L","DH2M","DHDN","DHVV","DHYC","DJ6G","DJD0","DJD1","DJD2","DJD3","DJQK","DJQL","DJY7","DK22",
		"DK9H","DK9J","DK9K","DKDJ","DKP2","DLN5","DLN6","DLN7","DLN8","DLN9","DLNC","DM5J","DM5K","DM5L","DM5M","DM5N","DM5P","DM5Q","DM5R","DM5T","DM5V","DM5W","DM5Y","DM6D","DM6F","DM6G",
		"DM6H","DM6J","DM6K","DM6L","DM6M","DM6N","DM6P","DM6Q","DM6R","DM6T","DM6V","DM6W","DM75","DMC8","DMC9","DMDG","DMDH","DMDJ","DMGG","DMGH","DMLF","DMLH","DMLJ","DMLK","DMLL","DMLM",
		"DMLN","DMLP","DMLQ","DMLR","DMLT","DMLV","DMM0","DMM1","DMM2","DMM3","DMM4","DMM5","DMM6","DMM7","DMM8","DMM9","DMMC","DMMD","DMMF","DMMH","DMMJ","DMMK","DMML","DMMM","DMMN","DMMP",
		"DMMQ","DMMR","DMMT","DMMV","DMMW","DMMY","DMN0","DMN1","DMN2","DMN3","DMN4","DMN5","DMN6","DMN7","DMN8","DMN9","DMNC","DMND","DMNF","DMNG","DMNH","DMNJ","DMNK","DMNL","DMNM","DMNN",
		"DMNP","DMNQ","DMNR","DMNT","DMNV","DMPG","DMPK","DMPL","DMPM","DMPN","DMPP","DMPQ","DMPR","DMQP","DMQT","DMQW","DMR2","DMR4","DMR5","DMR7","DMR8","DMR9","DMRC","DN77","DNC3","DNCM",
		"DNCN","DNGD","DNGF","DNGG","DNH5","DNHY","DNKM","DNKN","DNKP","DNKQ","DNKY","DNM4","DNMW","DNRD","DNTK","DNVK","DNVY","DR7W","DRDN","DRDP","DRDQ","DRDT","DRDW","DRF0","DRF1","DRF4",
		"DRHR","DRHT","DRJ7","DRJ9","DRJC","DRJD","DRJF","DRJG","DRJH","DRJJ","DRJK","DRJL","DRJM","DRJN","DRKM","DRKN","DRKP","DRKQ","DRKR","DRKT","DRKV","DRLN","DRMG","DRMH","DRMJ","DRMK",
		"DRMM","DRMN","DRMP","DRMQ","DRMR","DRMT","DRMV","DRMW","DRMY","DRN0","DRN1","DRN2","DRN3","DRN4","DRN5","DRN6","DRN7","DRN8","DRP8","DRP9","DRPC","DRPK","DRPL","DRPM","DRPN","DRPP",
		"DRPQ","DRPR","DRPT","DRPV","DRPW","DRPY","DRQ0","DRQ1","DRQ2","DRQ3","DRW1","DRW2","DRW3","DRW4","DRW5","DRW6","DRW7","DRWD","DT4G","DT4H","DT4J","DT54","DT55","DT56","DT57","DT58",
		"DT59","DT5C","DT5D","DT5F","DT5G","DT5H","DT5J","DT5L","DT5M","DT5N","DT5P","DT5Q","DT5R","DT5T","DT5V","DT5W","DT5Y","DT60","DT61","DT62","DT63","DT64","DT65","DT66","DT67","DT68",
		"DT69","DT6C","DT6D","DT6F","DT6G","DT6H","DT6J","DT6K","DT6L","DT6M","DT6N","DT6P","DT6R","DT9D","DT9F","DT9G","DT9H","DTCJ","DTCK","DTCL","DTCM","DTCT","DTCV","DTFJ","DTFK","DTFL",
		"DTFM","DTFN","DTFQ","DTFR","DTFT","DTFV","DTFW","DTFY","DTG0","DTHH","DTHJ","DTHK","DTHL","DTHM","DTHN","DTHP","DTHQ","DTHR","DTHT","DTHV","DTHW","DTHY","DTJ1","DTJ6","DTMK","DTML",
		"DTMM","DTMQ","DTMR","DTMV","DTMY","DTN0","DTN2","DTN3","DTN4","DTN5","DTWK","DTWL","DTWM","DTWN","DTWP","DTWQ","DTWR","DTWT","DTWV","DTWW","DTWY","DTY0","DTY3","DTY4","DTYT","DTYV",
		"DTYW","DTYY","DV00","DV01","DV02","DV03","DV04","DV05","DV06","DV07","DV08","DV09","DV0C","DV0D","DV0F","DV0G","DV0H","DV0J","DV0K","DV0L","DV0M","DV0N","DV10","DV11","DV13","DV14",
		"DV16","DV17","DV30","DV31","DV32","DV33","DV34","DV35","DV36","DV37","DV38","DV39","DV3D","DV3F","DV3G","DV3H","DV3J","DV3M","DV3P","DV3V","DV3Y","DV40","DV7L","DV7M","DV7N","DV7P",
		"DVF8","DVF9","DVHJ","DVHK","DVHL","DVHM","DVHN","DVHP","DVHQ","DVHR","DVHV","DVHW","DW13","DW33","DW34","DW35","DW36","DW37","DW38","DW39","DW3C","DW3D","DW3G","DW3H","DW3J","DW47",
		"DW48","DWYL","DWYM","DWYN","DY1J","DY1K","DY1L","DY1M","DY1N","DY1P","DY1Q","DY1R","DY1T","DY1V","DY1W","DY1Y","DY20","DY21","DY22","DY23","DY24","DY25","DY26","DY3G","DY3H","DY3J",
		"DY3V","DY3W","DY3Y","DY40","DY41","DY42","DY43","DY44","DY45","DY4C","DY5K","DY5P","DY5Q","DY5R","DY5T","DY5V","DY5W","DY5Y","DY60","DY6C","DY77","DY7G","DYG6","DYG7","DYG8","DYJ5",
		"DYJ6","DYK9","DYKC","DYL0","DYL1","DYL2","DYL4","DYL5","DYL6","DYL7","DYL8","DYL9","DYLC","DYLD","DYLF","DYLG","DYM2","DYM3","DYM4","DYM5","DYM6","DYM8","DYM9","DYMC","DYMF","DYMJ",
		"DYN4","DYNC","DYQJ","DYR1","DYW4","DYW5","F0HM","F0HN","F0HR","F0HT","F0HV","F0HY","F0J3","F0JC","F0JD","F0K6","F0V2","F13Y","F140","F16H","F16M","F16N","F16P","F16V","F1G2","F1G3",
		"F1G4","F1H8","F1H9","F1HC","F1YG","F1YH","F1YJ","F1YK","F1YL","F1YM","F24T","F26H","F26L","F298","F299","F2J4","F2J5","F2WQ","F2WV","F324","F325","F327","F328","F329","F32C","F38R",
		"F38T","F3JF","F3JG","F3JH","F3JJ","F3JK","F3JL","F447","F4J2","F4JL","F5WV","F5WW","F5Y1","F5Y3","F5Y4","F5Y5","F5Y6","F5Y7","F5Y8","F5Y9","F5YC","F5YD","F5YF","F5YG","F5YH","F5YJ",
		"F5YK","F5YL","F5YM","F5YN","F5YP","F686","F687","F68C","F68D","F6LH","F6LJ","F6VG","F761","F762","F78N","F78P","F78Q","F78T","F78Y","F790","F791","F7C1","F7F5","F7F6","F8D5","F8G8",
		"F8G9","F973","F97M","F9K9","F9Q0","F9RK","F9RL","F9RM","F9VV","F9VW","F9VY","F9W0","F9W1","F9W2","F9W3","FC08","FCCW","FCMM","FCQT","FD9G","FD9H","FD9J","FD9K","FDWK","FF58","FF59",
		"FF5C","FF5D","FF5F","FF5G","FF5H","FF5J","FF63","FF64","FF65","FF66","FF67","FF68","FF69","FF6C","FF6D","FF6F","FF6G","FF6H","FF6J","FF6K","FF6L","FF6M","FF6N","FF6P","FF6Q","FF6R",
		"FF6T","FF6V","FF6W","FF6Y","FF70","FF71","FF72","FF73","FF74","FF75","FF7M","FFVW","FFVY","FFW6","FFW7","FFW8","FFW9","FFWC","FFWD","FFWF","FFWG","FFWH","FFWJ","FFWK","FFWL","FFWM",
		"FFWN","FFWP","FFWQ","FG46","FGC4","FGML","FGMR","FGMT","FHP7","FL8N","FL98","FLNH","FLNJ","FLNK","FM89","FM8L","FM8M","FM8N","FMLG","FP12","FP14","FP39","FRFP","FT14","FV36","FV3D",
		"FV3K","FV3T","FV48","FV4C","FV5H","FV5M","FV5W","FV67","FV6W","FV77","FV7P","FV87","FV89","FV8P","FV8Q","FV8T","FV9C","FV9F","FV9K","FV9Q","FVC6","FVC7","FVC8","FVCP","FVF0","FVF6",
		"FW56","FW57","FWL4","FWW3","FWW4","FWW5","FWW6","FYG9","FYGC","FYGD","FYGF","G05T","G354","G3FY","G430","G584","GCN1","GCN2","GCN3","GCN4","GDJL","GDL2","GF65","GF82","GF83","GF84",
		"GF85","GKJQ","GKJR","GKK2","GKK3","GKK4","GKK5","GL69","GL6C","GL6D","GL6F","GL6G","GL6H","GR88","GR89","GR8C","GR8D","GR8F","GR8G","GTGW","GTHR","GTHT","GTHV","GTHW","GTHX","GTHY",
		"GTJ0","GTJ1","GTJ2","GTJ3","GTJ4","GTJ6","GTJ7","GTJ8","GTJ9","GTJC","GTJD","H1DK","H1DN","H3QW","H3QX","H3QY","H3R5","H3R6","H3R7","H6LL","H6LM","H6LN","H6LP","H6LQ","H6LR","H6LT",
		"H6LV","H6M1","H6M2","H6M3","H6M4","H6M5","H6M6","H6M7","H6M8","HD8M","HDNK","HRMD","HRMF","HRMG","JC5J","ST61"
	};

    const char *alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	
	const char *weeks = "123456789CDFGHJKLMNPQRTVWXY";

	/* Update the last 16 bytes depending on the game ID */
    unsigned char snAndGameID[SN_LEN + GAMEID_LEN] = {
        0,0,0,0,0,0,0,0,0,0,0,0,

        0xF7,0x10,0x68,0x4E,0x64,0x43,0xEC,0x4B,
        0xE0,0x26,0x13,0xFE,0x03,0xD0,0x21,0x06,
    };

	register char	    *sn = snAndGameID;
	
	sn[0] = argv[1][0];
	sn[1] = argv[1][1];
	
	if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
	for (int plantcodeidx = 0 ; plantcodeidx < ALPHA_LEN ; ++plantcodeidx) {
		sn[2] = alphanumeric[plantcodeidx];
		if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
		
		for (int yearidx = 0 ; yearidx < YEAR_COUNT ; ++yearidx) {
			sn[3] = years[yearidx];
			if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
			
			for (int weekidx = 0 ; weekidx < WEEK_LEN ; ++weekidx) {
				sn[4] = weeks[weekidx];
				if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
				update(sn, SN_LEN, TOTAL_CANDIDATES);
				
				for (int i_1 = 0 ; i_1 < ALPHA_LEN ; ++i_1) {
					sn[5] = alphanumeric[i_1];
					if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
					
					for (int i_2 = 0 ; i_2 < ALPHA_LEN ; ++i_2) {
						sn[6] = alphanumeric[i_2];
						if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
						
						for (int i_3 = 0 ; i_3 < ALPHA_LEN ; ++i_3) {
							sn[7] = alphanumeric[i_3];
							if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
						
							for (int modelidx = 0 ; modelidx < MODEL_COUNT ; ++modelidx) {
								sn[8] = models[modelidx][0];
								sn[9] = models[modelidx][1];
								sn[10] = models[modelidx][2];
								sn[11] = models[modelidx][3];
								
								if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
							}
						}
					}
				}
			}
		}
	}

    return 0;
}