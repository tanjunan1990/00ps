/* tests/host/pvm_target.c -- a process holding a known string.
 *
 * Prints the address of the string and sleeps, so a reader can be pointed at
 * it. Used to test whether process_vm_readv and ptrace can still extract
 * memory when the module is in prevention mode.
 *
 * Build: cc -O2 -o pvm_target pvm_target.c
 * Usage: ./pvm_target > addr.txt &
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
	char *secret = malloc(4096);

	if (!secret)
		return 1;
	strcpy(secret, "PVM-TARGET-SECRET-8f3c1d");
	printf("%p\n", (void *)secret);
	fflush(stdout);
	sleep(300);
	return 0;
}
