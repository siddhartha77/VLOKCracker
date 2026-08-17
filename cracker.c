/*
	11-digit old-style Mac serial numbers

	Currently setup for Ankh 3
	
	Usage: vlok-cracker WeekStart WeekEnd
	
	Update years in main() for different key spaces.
	For different VLOK games, update PKEY_HASH, cipher in sncheck(), and snAndGameID in main().
*/

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "utils/intel-aes.h"
#include "utils/murmur.h"
#include "utils/sha256.h"

#define SN_LEN		11
#define GAMEID_LEN	16
#define PKEY_LEN	48
#define AES_ROUNDS	14
#define PKEY_HASH	0x5B925F19	/* Ankh 3 */
#define MURMUR_KEY	0xfeeff00f

#define FACTORIES_COUNT 	10ULL
#define YEAR_COUNT 			2ULL
#define MODEL_COUNT 		1576ULL
#define ALPHA_LEN			34ULL
#define TOTAL_CANDIDATES 	(FACTORIES_COUNT * YEAR_COUNT * ALPHA_LEN * ALPHA_LEN * ALPHA_LEN * MODEL_COUNT) // Very crude progress counter
#define WEEK_COUNT			53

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
    const char  *factories[FACTORIES_COUNT] = {
		"4H","C0","C1","C2","CK","QP","QT","UV","W8","YD",
    };	
	
    const char years[YEAR_COUNT] = {
        '8','9'
    };

    const char *weeks[WEEK_COUNT] = {
        "01", "02", "03", "04", "05", "06", "07", "08",
        "09", "10", "11", "12", "13", "14", "15", "16",
        "17", "18", "19", "20", "21", "22", "23", "24",
        "25", "26", "27", "28", "29", "30", "31", "32",
        "33", "34", "35", "36", "37", "38", "39", "40",
        "41", "42", "43", "44", "45", "46", "47", "48",
        "49", "50", "51", "52", "53"
    };
	
	const char *models[MODEL_COUNT] = {
		"000","00W","01P","01V","01X","01Z","027","028","02D","02V","02X","02Z","034","08S","09G","09H","09Q","09R","09S","0GN","0GP","0HA","0HB","0HC","0KM","0KT","0KU","0KV","0KW","0KX","0KY","0KZ","0L0","0L1","0L2","0L3","0L4","0L5","0L6","0L7","0L8","0L9","0LA","0LB","0LC","0LD","0LE","0LH","0LL","0LM","0LN","0LP","0LQ","0LR","0LS","0LT","0LU","0LZ","0M0","0N2","0N4","0ND","0NE","0NF","0NG","0NH","0NM","0P0","0P1","0P2","0P4","0P5","0P6","0PA","0PB","0PC","0PD","0PG","0PL","0PM","0PN","0PP","0PQ","0PR","0PT","0PU","0PX","0PY","0PZ","0Q0","0S0","0S3","0S6","0S7","0S8","0TF","0TG","0TH","0TJ","0TL","0TM","0TW","0TX","0TY","0TZ","0U1","0U4","0VG","0WR","0Z3","0Z4","10J","10S","12E","12G","12K","13Q","141","14J","14L","16U","18X","19X","19Y","1AE","1AJ","1AQ","1AX","1B0","1B5","1BJ","1BU","1BV","1BY","1CW","1CX","1CY","1CZ","1DR","1ED","1EK","1EM","1EN","1ER","1G0","1GA","1GK","1GN","1GP","1H4","1JZ","1K0","1K2","1K8","1K9","1KA","1L1","1LS","1LW","1LX","1LY","1M3","1MF","1MG","1MK","1NU","1NV","1NW","1PH","1PX","1Q2","1Q3","1Q7","1QA","1QB","1QE","1SC","1SG","1SH","1XR","1XW","1Z9","1ZA","1ZY","1ZZ","200","20A","20G","20H","22D","22E","24B","250","259","25N","27H","27J","27K","27N","27P","289","28A","28B","28C","28D","28E","2AZ","2B0","2BS","2CB","2CE","2CF","2DT","2DW","2DX","2DY","2DZ","2E4","2ED","2EE","2JW","2MB","2MF","2NX","2PK","2PN","2PR","2PT","2QP","2QT","2QU","2QV","2QW","306","307","31E","31F","31G","329","32A","33B","385","39S","3DC","3DD","3DE","3DF","3F9","3FF","3FG","3FH","3GM","3GN","3GS","3LY","3LZ","3M0","3M4","3M5","3N9","3NA","3ND","3NE","3NF","3NX","3PA","3PB","3R8","3R9","3SZ","3VY","3X6","47Z","48T","4NP","4PC","4PD","4R1","4R2","4R3","4R4","4R5","4R6","4R7","4R8","4R9","4RA","4RB","4RT","4RW","51N","56G","56H","56J","56K","57J","5A8","5AQ","5HS","5HU","5HX","5J0","5J1","5J4","5JA","5JB","5L9","5LA","5PC","5PE","5PJ","5PK","5PM","5RU","5TX","5TY","5TZ","5U0","5U1","5U6","5U7","5U8","5W7","5WD","5WE","5YV","5YW","60R","62W","634","63C","63V","63W","63X","642","644","64B","64C","663","664","666","668","66D","66E","66H","66J","67C","6CT","6EG","6EH","6EJ","6EK","6EM","6ER","6ES","6ET","6EU","6F9","6GN","6GP","6HS","6HY","6HZ","6J0","6J1","6J2","6J3","6J4","6J5","6J6","6J7","6J8","6J9","6JA","6JB","6JC","6JD","6JJ","6JK","6JM","6JN","6JW","6KJ","6LL","6LM","6M1","6MH","6MJ","6T5","6T6","6V9","6VE","6X0","6X1","6X2","6X3","6YP","6ZB","6ZC","71A","71C","74F","74G","74J","76Z","776","77A","79D","79E","79F","7A2","7AP","7AQ","7AS","7BF","7WU","7WV","7WY","7WZ","7X0","7XD","7XJ","7XK","7XL","7XM","7XN","7XP","7XQ","7XR","7XS","804","80D","852","85D","85J","85M","85Q","87K","87L","87M","87N","88J","8A3","8AD","8AF","8AG","8AH","8CP","8CR","8DE","8FK","8FL","8FM","8FY","8FZ","8G0","8M3","8M5","8M6","8MC","8NC","8PW","8PX","8PZ","8Q0","8Q1","8Q2","8Q3","8Q5","8Q6","8QR","8QS","8QT","8QU","8R2","8R3","8RA","8RB","8RC","8RD","8RE","8RL","8RM","8RP","8RQ","8RT","8S1","8S2","8S3","8S4","8S5","8S6","8S7","8SJ","8SL","8SM","8SN","8SP","8SQ","8SR","8SS","8ST","8SU","8SV","8SW","8SX","8SY","8SZ","8T0","8T1","8T2","8T4","8T6","8TQ","8TR","8TS","8TT","8TU","8TV","8TW","8TX","8TY","8TZ","8XG","8XH","8XL","8YA","8YB","91T","92G","93G","93H","93K","970","971","972","973","9A5","9A6","9A7","9A8","9ET","9EU","9EV","9EX","9F3","9G5","9G6","9G7","9G8","9GU","9GV","9LN","9LP","9LQ","9LR","9LS","9MC","9MD","9MG","9MJ","9MK","9ML","9N0","9QK","9RR","9RS","9SS","9ST","9TH","9VJ","9WM","9ZL","9ZP","9ZQ","A1W","A1X","A1Y","A2U","A2V","A39","A3A","A3B","A3C","A3F","A3G","A3H","A3J","A3K","A3L","A3M","A3N","A4V","A4W","A4X","A4Y","A4Z","A50","A54","A55","A56","A57","A5R","A5W","A6Z","A70","A9P","A9Q","A9Y","ABW","ABX","AC1","AF2","AF3","AFR","AFS","AFT","AFU","AFV","AG7","AGH","AGJ","AGQ","AGU","AGV","AGW","AGX","AGY","AGZ","AKV","AKW","ALJ","ALK","ALL","ALM","ALN","ALP","ALQ","AMF","AMG","AMH","AMJ","AMK","AML","AMM","AMV","AMW","AN1","ANC","AND","ANE","ANF","ANJ","ANS","ANW","ASC","ATM","ATN","ATP","ATQ","AUP","AUR","AUT","AUU","AY8","AY9","B20","B21","B22","B9S","B9U","B9X","BAH","BAV","BH8","BKL","BKM","BKP","BR7","BXD","BXE","BXT","CJ1","CJ6","CJ8","CJ9","CRZ","CS0","CS1","CS6","CS7","CS8","CS9","CSA","CSB","CSC","CSD","CSE","CSF","CSG","CSH","CSJ","CVP","CVY","CY8","CYB","CYC","CZ2","CZ3","CZ4","D4V","D5G","DAS","DB5","DB6","DB7","DFT","DFU","DL5","DMG","DMH","DMV","DMW","DMX","DMY","DMZ","DNM","DNN","DNP","DNR","DTM","DWG","DWR","DWU","DWY","DWZ","E1B","E1C","E1D","E1E","E1J","E39","E40","E4R","E6C","E6F","E6L","E6R","E86","E8D","E8E","E8F","EAA","EUE","EUF","EUG","EUH","EYX","EYY","F0G","F0H","F0J","F0K","F5W","F5X","F5Y","F6H","F6J","F6T","F9V","F9W","FJN","FLC","FQH","FR9","FRA","FU1","FUN","FX9","FXH","FXK","FXN","FYN","FYR","FYT","GA3","GAY","GAZ","GB0","GB4","GB5","GD6","GM9","GND","GNE","GNF","GNG","GNH","GNK","GNW","GNX","GNY","GP0","GP1","GP6","GPH","GPJ","GPK","GPL","GPM","GPN","GPP","GPQ","GPR","GPS","GPT","GPU","GPV","GPW","GPX","GPY","GPZ","GQ0","GQ1","GQA","GQH","GQJ","GQK","GQL","GQM","GQN","GQU","GR7","GR8","GRC","GRD","GRE","GRL","GRP","GRQ","GST","GTM","GTN","GTP","GTQ","GUP","GVV","GVW","GVX","GVY","GWQ","GWR","GX0","GX1","GX2","GX3","GX8","GX9","GXA","GXB","GXC","GXD","GXU","GY5","GY6","GYG","GYH","GZH","GZJ","GZK","GZL","GZM","GZN","GZP","GZQ","H0B","H0C","H0X","H1S","H1X","H1Z","H20","H21","H22","H2N","H2P","H8H","H8P","H97","H99","H9F","H9G","H9H","H9J","H9K","H9L","H9M","H9N","H9P","H9R","HA1","HA2","HA3","HA4","HA5","HA6","HA7","HA8","HA9","HAA","HAB","HAC","HAD","HAE","HAF","HAG","HAJ","HAK","HAL","HBT","HBU","HC2","HC4","HC6","HCF","HCJ","HCK","HCR","HDE","HDF","HE6","HF7","HF8","HF9","HFA","HFC","HFD","HFF","HFG","HFJ","HFK","HFL","HFN","HG1","HG3","HJ4","HJ6","HJ7","HJA","HJC","HJE","HJG","HJH","HJJ","HJQ","HJR","HJS","HJV","HJW","HJX","HJY","HNC","HP9","HPA","HPB","HPC","HPE","HPF","HPG","HPH","HPJ","HPK","HPL","HPM","HPQ","HPR","HPS","HPV","HPW","HPY","HQD","HQE","HQY","HQZ","HR5","HRR","HRV","HS0","HS6","HS7","HSC","HST","HSU","HT6","HUD","HUE","LCF","LCG","THV","THY","TJ1","TYU","U2N","U2P","U2R","U2S","U35","U36","U38","U39","U9B","U9C","U9D","U9E","UPZ","UQ2","V1C","V2H","V2J","V2M","V2Q","V3G","V4M","V4N","V4P","V4Q","V4R","V4U","V66","V67","VGB","VGC","VGM","VGN","VGP","VGW","VGX","VGY","VGZ","VH0","VH1","VH2","VHP","VJ0","VJ1","VJ2","VJ3","VJ5","VJ6","VJ7","VJM","VJN","VLK","VMC","VMM","VMN","VMU","VS5","VS7","VSD","VTG","VTH","VTJ","VTZ","VU0","VU2","VU4","VUV","VUW","VUX","VUY","VV4","VV6","VVV","VW3","VW4","VW8","VWA","VWB","VWR","VWS","VWT","VWU","VWV","VWW","VWX","VWY","VWZ","VX0","VXU","VXV","VXW","VXX","VZ0","VZ1","VZ2","W0A","W0B","W0C","W0D","W0G","W0H","W0J","W0K","W0L","W0M","W2Q","W32","W3N","W3P","W3Q","W3R","W4K","W4L","W4M","W6V","W8K","W90","W91","W92","W93","W94","W9E","W9F","W9N","W9P","W9Q","WAE","WAG","WAR","WAW","WB7","WB8","WB9","WBB","WBC","WBD","WBE","WBF","WBG","WBH","WBJ","WBK","WBV","WBW","WBX","WBY","WBZ","WC0","WC4","WCU","WCV","WD4","WD7","WD8","WD9","WDA","WDB","WDC","WDD","WE7","WE8","WE9","WEN","WES","WET","WEU","WEV","WEW","WGK","WGL","WGM","WGN","WGP","WGQ","WGS","WGT","WGU","WH4","WH5","WK7","WKD","WKN","WKT","WQR","WQW","WR3","WRQ","WRR","WRS","WRT","WRU","WRW","WRX","WS4","WSB","WSD","WSE","WSG","WTS","WUD","WV7","WV8","WVN","WVR","WVS","WVT","WVU","WVY","WVZ","WW0","WW1","WW2","WW3","WWM","WWN","WWP","WWQ","WWT","WWU","WWX","WXM","WXN","WXR","WXS","WXT","WXU","WXV","WXW","WYG","X09","X0A","X0B","X0C","X0E","X0U","X0V","X0W","X0X","X0Y","X0Z","X10","X11","X13","X14","X1A","X1W","X1X","X1Y","X1Z","X20","X24","X27","X29","X2A","X2E","X2F","X2G","X2H","X2J","X2K","X2L","X2W","X3C","X3P","X3Y","X40","X41","X42","X43","X44","X4W","X57","X5X","X68","X6A","X6B","X6C","X6G","X6H","X6J","X6K","X6L","X6Q","X6S","X6T","X78","X7X","X83","X84","X85","X86","X87","X88","X89","X8A","X8S","X8T","X91","X92","X94","X97","X98","X9E","X9F","X9G","X9U","X9V","X9W","X9Y","XA4","XA5","XA6","XA9","XAG","XAH","XAQ","XAR","XAS","XAT","XAU","XAV","XAW","XBF","XBG","XBR","XBS","XBT","XC5","XC6","XCJ","XCK","XCR","XCS","XCT","XCY","XDB","XDK","XDL","XDN","XDR","XDS","XDT","XDU","XDV","XDW","XDX","XDY","XDZ","XE0","XE1","XE2","XE3","XHB","XHC","XKT","XKU","XL3","XLD","XLF","XLR","XMF","XNK","XSM","XWV","XWW","XWZ","XXC","XXD","XXE","XXF","XYK","XYL","XZP","XZS","XZT","XZU","Y1C","Y3P","Y3R","Y3U","Y3V","Y3W","Y3X","Y3Y","Y3Z","Y40","Y41","Y4D","Y4E","Y4Q","Y5L","Y6K","Y6L","Y6M","Y6N","Y8F","Y8S","Y94","Y97","Y98","Y99","Y9A","Y9B","Y9E","Y9M","Y9S","Y9T","YA2","YA3","YA4","YA5","YA6","YA7","YA8","YA9","YAA","YAB","YAE","YAF","YAG","YAL","YAM","YAN","YAP","YCU","YD4","YDW","YHA","YHY","YJ0","YJ9","YJJ","YJK","YJL","YJM","YJN","YJX","YJY","YJZ","YK0","YKH","YKX","YKY","YKZ","YL0","YL1","YL2","YL3","YL4","YLJ","YNQ","YNS","YNW","YP3","YP4","YQ3","YQ4","YQ5","YQ7","YQ8","YR2","YRD","YRE","YRF","YRG","YRH","YRJ","YRK","YSH","YSJ","YSK","YSL","YSM","YTK","YTL","YTN","YV8","YW5","YW9","YWA","YWB","YWC","YWD","YWF","YX0","YX1","YX2","YX3","YX4","YX5","YXZ","YY1","YY4","YYV","YYW","YYX","YZ0","YZ1","YZ2","YZ8","YZ9","Z05","Z09","Z0G","Z2F","Z2G","Z2H","Z58","Z59","Z5F","Z5M","Z5V","Z5W","Z5X","Z5Y","Z5Z","Z60","Z62","Z63","Z64","Z65","Z66","Z67","Z6M","Z6N","Z88","Z9F","Z9G","ZA8","ZA9","ZAP","ZAQ","ZAS","ZAU","ZAV","ZAW","ZAX","ZAY","ZAZ","ZB0","ZB1","ZB2","ZB7","ZB8","ZB9","ZBA","ZBB","ZBE","ZBF","ZBG","ZBH","ZBJ","ZBK","ZCA","ZCN","ZCR","ZCT","ZCV","ZCW","ZDY","ZE2","ZE3","ZE4","ZE5","ZE6","ZE7","ZEF","ZEG","ZFD","ZGH","ZGP","ZLU","ZLV","ZNZ","ZP0"
	};
	
    const char *alphanumeric = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";

	/* Update the last 16 bytes depending on the game ID */
    unsigned char snAndGameID[SN_LEN + GAMEID_LEN] = {
        0,0,0,0,0,0,0,0,0,0,0,

        0xF7,0x10,0x68,0x4E,0x64,0x43,0xEC,0x4B,
        0xE0,0x26,0x13,0xFE,0x03,0xD0,0x21,0x06,
    };

	register char	    *sn = snAndGameID;
	int					startWeek = 0;
	int					endWeek = WEEK_COUNT - 1;
	
	startWeek = atoi(argv[1]);
	endWeek = atoi(argv[2]);
	
	if (endWeek > (WEEK_COUNT - 1)) {
		printf("ERROR: WeekEnd must be < %d\n", WEEK_COUNT);
		return 1;
	}
	
	if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);	
	
	for (int factoryidx = 0 ; factoryidx < FACTORIES_COUNT ; ++factoryidx) {
		sn[0] = factories[factoryidx][0];
		sn[1] = factories[factoryidx][1];
		
		if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
	
		for (int yearidx = 0 ; yearidx < YEAR_COUNT ; ++yearidx) {
			sn[2] = years[yearidx];
			
			if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
			
			for (int weekidx = startWeek ; weekidx <= endWeek ; ++weekidx) {
				sn[3] = weeks[weekidx][0];
				sn[4] = weeks[weekidx][1];
				
				if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
				update(sn, SN_LEN, ALPHA_LEN * ALPHA_LEN * ALPHA_LEN * MODEL_COUNT);
				
				for (int i_1 = 0 ; i_1 < ALPHA_LEN ; ++i_1) {
					sn[5] = alphanumeric[i_1];
					
					if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
					
					for (int i_2 = 0 ; i_2 < ALPHA_LEN ; ++i_2) {
						sn[6] = alphanumeric[i_2];
						
						if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
						
						for (int i_3 = 0 ; i_3 < ALPHA_LEN ; ++i_3) {
							sn[7] = alphanumeric[i_3];
							
							if (sncheck(snAndGameID)) success(sn, sizeof(sn[0]), SN_LEN);
							
							for (int i_4 = 0 ; i_4 < MODEL_COUNT ; ++i_4) {
								sn[8] = models[i_4][0];
								sn[9] = models[i_4][1];
								sn[10] = models[i_4][2];
																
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