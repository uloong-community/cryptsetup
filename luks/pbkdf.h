/* */

void PBKDF2_HMAC_SHA1(const char *password, unsigned int passwordLen, 
			const char *salt, unsigned int saltLen, unsigned int iterations, 
			char *dKey, unsigned int dKeyLen);

unsigned int PBKDF2_performance_check();
