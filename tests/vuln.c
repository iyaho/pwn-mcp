#include <stdio.h>
#include <string.h>
void win(){ puts("flag{test}"); }
void vuln(){ char buf[32]; printf("> "); gets(buf); printf(buf); }
int main(){ setvbuf(stdout,0,2,0); vuln(); return 0; }
