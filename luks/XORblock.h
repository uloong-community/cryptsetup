static void inline XORblock(char *src1, char *src2, char *dst, unsigned int n)
{
	unsigned int j;
	for(j=0; j<n; j++)
		dst[j] = src1[j] ^ src2[j];
}
