#define _GNU_SOURCE
#include <emmintrin.h>
#include <fcntl.h>
#include <immintrin.h>
#include <sched.h>
#include <semaphore.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <x86intrin.h>

typedef unsigned long long ull;
struct shared_mem_t {
  sem_t sem;
  size_t idx;
  int pinned_cpu;
  char pad[0xFD4]; // pad to fill the firs page
  char memory[0x1000 * 256];
};

void pin_cpu(int cpu) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  if (sched_setaffinity(0, sizeof(set), &set) == -1) {
    perror("failed sched_setaffinity");
    exit(EXIT_FAILURE);
  }
  return;
}

struct shared_mem_t *init_shm() {
  int fd = shm_open("cookie", O_RDWR, 0);

  if (fd == -1) {
    perror("shm_open failed");
    exit(EXIT_FAILURE);
  }

  struct shared_mem_t *shm_obj =
      mmap((void *)0xb17e000, sizeof(struct shared_mem_t),
           PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);

  return shm_obj;
}

int main() {
  struct shared_mem_t *shm_obj = init_shm();
  pin_cpu(shm_obj->pinned_cpu);

  sem_post(&shm_obj->sem); // run this to wake main process
                           // and have it read a flag byte

  return 0;
}
