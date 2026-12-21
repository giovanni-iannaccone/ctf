#include <stddef.h>
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

char flag[128];
struct shared_mem_t {
  sem_t sem;
  size_t idx;
  int pinned_cpu;
  char pad[0xFD4]; // pad to fill the first page
  char memory[0x1000 * 256];
};

int pin_cpu() {
  cpu_set_t set;
  if (sched_getaffinity(0, sizeof(set), &set) == -1) {
    perror("failed sched_getaffinity");
    exit(EXIT_FAILURE);
  }
  int cpu_num = time(NULL) % CPU_COUNT(&set);
  CPU_ZERO(&set);
  CPU_SET(cpu_num, &set);
  if (sched_setaffinity(0, sizeof(set), &set) == -1) {
    perror("failed sched_setaffinity");
    exit(EXIT_FAILURE);
  }
  return cpu_num;
}

void read_flag() {
  memset(flag, 0, 128);
  int fd = open("/flag", O_RDONLY);
  if (fd == -1) {
    perror("open /flag failed");
    exit(EXIT_FAILURE);
  }
  read(fd, flag, 128);
  close(fd);
  return;
}

struct shared_mem_t *init_shared_memory() {
  int fd = shm_open("/cookie", O_CREAT | O_RDWR, 0666);
  if (fd == -1) {
    perror("shm_open failed");
    exit(EXIT_FAILURE);
  }
  ftruncate(fd, sizeof(struct shared_mem_t));
  struct shared_mem_t *shm_obj =
      mmap((void *)0xb17e000, sizeof(struct shared_mem_t),
           PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  return shm_obj;
}

int main() {
  struct shared_mem_t *shm_obj = init_shared_memory();
  shm_obj->pinned_cpu = pin_cpu();
  read_flag();

  sem_init(&shm_obj->sem, 1, 0);
  printf("waiting for semaphore to access memory...\n");
  while (1) {
    sem_wait(&shm_obj->sem);
    if (shm_obj->idx < 128) {
      volatile char accessed_value =
          shm_obj->memory[(unsigned char)flag[shm_obj->idx] * 0x1000];
    }
  }
  return 0;
}
