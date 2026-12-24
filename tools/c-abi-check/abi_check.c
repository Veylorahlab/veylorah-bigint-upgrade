// Calls the FCMP++ C interface the way the C++ side does, with scalars and points passed and
// returned by value, and prints everything it gets back. The output depends on nothing but the
// library linked in, so two builds of libfcmp_pp_rust.a with the same C ABI and the same
// in-memory encoding of scalars and points print the same text.
//
// Built and run by run.sh.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fcmp++.h"

static void print(const char *label, const void *data, size_t len)
{
  const uint8_t *bytes = (const uint8_t *) data;
  printf("%s = ", label);
  for (size_t i = 0; i < len; ++i)
    printf("%02x", bytes[i]);
  printf("\n");
}

static void check(int ok, const char *what)
{
  if (!ok)
  {
    fprintf(stderr, "abi_check: %s failed\n", what);
    exit(1);
  }
}

static void print_helios_point(const char *label, const struct HeliosPoint *point)
{
  char name[128];
  uint8_t bytes[32];
  helios_point_to_bytes(point, bytes);
  snprintf(name, sizeof(name), "%s.bytes", label);
  print(name, bytes, sizeof(bytes));
  snprintf(name, sizeof(name), "%s.memory", label);
  print(name, point, sizeof(*point));
}

static void print_selene_point(const char *label, const struct SelenePoint *point)
{
  char name[128];
  uint8_t bytes[32];
  selene_point_to_bytes(point, bytes);
  snprintf(name, sizeof(name), "%s.bytes", label);
  print(name, bytes, sizeof(bytes));
  snprintf(name, sizeof(name), "%s.memory", label);
  print(name, point, sizeof(*point));
}

int main(void)
{
  // Returned by value
  const struct HeliosScalar helios_zero = helios_zero_scalar();
  const struct SeleneScalar selene_zero = selene_zero_scalar();
  print("helios_zero_scalar.memory", &helios_zero, sizeof(helios_zero));
  print("selene_zero_scalar.memory", &selene_zero, sizeof(selene_zero));

  const struct HeliosPoint helios_init = helios_hash_init_point();
  const struct SelenePoint selene_init = selene_hash_init_point();
  print_helios_point("helios_hash_init_point", &helios_init);
  print_selene_point("selene_hash_init_point", &selene_init);

  // Selene scalars written through a pointer, then read back by C as opaque memory
  struct SeleneScalar selene_scalars[6];
  for (size_t i = 0; i < 6; ++i)
  {
    uint8_t encoding[32];
    char name[64];
    for (size_t j = 0; j < 32; ++j)
      encoding[j] = (uint8_t) (0x11 * (i + 1) + 7 * j);
    encoding[31] &= 0x3f;
    check(selene_scalar_from_bytes(encoding, &selene_scalars[i]) == 0, "selene_scalar_from_bytes");
    snprintf(name, sizeof(name), "selene_scalar[%zu].memory", i);
    print(name, &selene_scalars[i], sizeof(selene_scalars[i]));
    uint8_t decoded[32];
    selene_scalar_to_bytes(&selene_scalars[i], decoded);
    check(memcmp(encoding, decoded, 32) == 0, "selene_scalar_to_bytes");
  }

  // Point, offset, scalar and slice by value; point back through a pointer
  struct SelenePoint selene_hash;
  const struct SeleneScalarSlice selene_children = { selene_scalars, 6 };
  check(hash_grow_selene(selene_init, 0, selene_zero, selene_children, &selene_hash) == 0,
    "hash_grow_selene");
  print_selene_point("hash_grow_selene", &selene_hash);

  // Replace the child at offset 2
  struct SelenePoint selene_hash_replaced;
  const struct SeleneScalarSlice selene_replacement = { &selene_scalars[5], 1 };
  check(hash_grow_selene(selene_hash, 2, selene_scalars[2], selene_replacement,
    &selene_hash_replaced) == 0, "hash_grow_selene (replace)");
  print_selene_point("hash_grow_selene.replaced", &selene_hash_replaced);

  // Point by value, scalar of the other curve back through a pointer
  struct HeliosScalar helios_scalars[3];
  check(selene_point_to_helios_scalar(selene_init, &helios_scalars[0]) == 0,
    "selene_point_to_helios_scalar");
  check(selene_point_to_helios_scalar(selene_hash, &helios_scalars[1]) == 0,
    "selene_point_to_helios_scalar");
  check(selene_point_to_helios_scalar(selene_hash_replaced, &helios_scalars[2]) == 0,
    "selene_point_to_helios_scalar");
  for (size_t i = 0; i < 3; ++i)
  {
    char name[64];
    uint8_t bytes[32];
    snprintf(name, sizeof(name), "helios_scalar[%zu].memory", i);
    print(name, &helios_scalars[i], sizeof(helios_scalars[i]));
    helios_scalar_to_bytes(&helios_scalars[i], bytes);
    snprintf(name, sizeof(name), "helios_scalar[%zu].bytes", i);
    print(name, bytes, sizeof(bytes));
  }

  struct HeliosPoint helios_hash;
  const struct HeliosScalarSlice helios_children = { helios_scalars, 3 };
  check(hash_grow_helios(helios_init, 0, helios_zero, helios_children, &helios_hash) == 0,
    "hash_grow_helios");
  print_helios_point("hash_grow_helios", &helios_hash);

  struct HeliosPoint helios_hash_replaced;
  const struct HeliosScalarSlice helios_replacement = { &helios_scalars[0], 1 };
  check(hash_grow_helios(helios_hash, 1, helios_scalars[1], helios_replacement,
    &helios_hash_replaced) == 0, "hash_grow_helios (replace)");
  print_helios_point("hash_grow_helios.replaced", &helios_hash_replaced);

  struct SeleneScalar from_helios;
  check(helios_point_to_selene_scalar(helios_hash, &from_helios) == 0,
    "helios_point_to_selene_scalar");
  print("helios_point_to_selene_scalar.memory", &from_helios, sizeof(from_helios));

  // Points decoded from bytes must equal the points C already holds
  uint8_t encoded[32];
  struct SelenePoint selene_decoded;
  selene_point_to_bytes(&selene_hash, encoded);
  check(selene_point_from_bytes(encoded, &selene_decoded) == 0, "selene_point_from_bytes");
  print_selene_point("selene_point_from_bytes", &selene_decoded);
  struct HeliosPoint helios_decoded;
  helios_point_to_bytes(&helios_hash, encoded);
  check(helios_point_from_bytes(encoded, &helios_decoded) == 0, "helios_point_from_bytes");
  print_helios_point("helios_point_from_bytes", &helios_decoded);

  // A point by value into a heap object owned by the library
  struct TreeRootUnsafe *root = NULL;
  check(selene_tree_root(selene_hash, &root) == 0 && root != NULL, "selene_tree_root");
  destroy_tree_root(root);
  root = NULL;
  check(helios_tree_root(helios_hash, &root) == 0 && root != NULL, "helios_tree_root");
  destroy_tree_root(root);

  return 0;
}
