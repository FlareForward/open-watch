# Evidence For Detector Rules

Each rule below fingerprints a specific upstream commit; the URL, the changed lines and the regression-test shape are recorded so anyone can check them.

## Vectorized/solady 314012ea

- Date: 2026-09-01.
- URL: https://github.com/Vectorized/solady/commit/314012eac79efa8246e22db02eaf27a2a59dba87
- Changed library lines fingerprinted: in `src/utils/EnumerableSetLib.sol` and `src/utils/g/EnumerableSetLib.sol`, `indexOf(AddressSet storage set, address value)` adds `value := shr(96, shl(96, value))` before zero-sentinel handling.
- Regression trigger shape: tests add address zero and addresses `1..4`, then call `addressSet.indexOf` with dirty address values created by `or(a, shl(160, dirt))`; the lazy small-set case adds zero and one, then calls `indexOf` with dirty upper bits.
- Evidence reviewed: commit JSON, patches for both library copies, and added tests `testIndexOfDirtyUpperBits`, `testIndexOfDirtyUpperBitsLazy`, and `_dirtyAddress`.

## Vectorized/solady be4758af

- Date: 2026-09-01.
- URL: https://github.com/Vectorized/solady/commit/be4758afbc9db775f8d146c7367da18c96671ba7
- Changed library lines fingerprinted: in `src/utils/LibTransient.sol` and `src/utils/g/LibTransient.sol`, `top` and `pop` replace `if iszero(topPtr)` / `if iszero(lastTopPtr)` with `if iszero(shl(128, topPtr))` / `if iszero(shl(128, lastTopPtr))`.
- Regression trigger shape: place one TStack item, call `clear()` one to three times, assert `length() == 0` and `peek() == 0`, then `top()` or `pop()` must revert with `StackIsEmpty`; a separate test confirms `clear` isolates fresh items without wiping the abandoned old region.
- Evidence reviewed: commit JSON, patches for both library copies, and added tests `testClearedStackTopReverts`, `testClearedStackPopReverts`, helper wrappers, and `testStackClearIsolatesItems`.

## Vectorized/solady 9d77aefd

- Date: 2026-09-02.
- URL: https://github.com/Vectorized/solady/commit/9d77aefd8740dca00bd45d29e5688608da84faa9
- Changed library lines fingerprinted: in `LibBytes.uint8At`, short-form storage now first checks `if iszero(lt(i, and(packed, 0xff))) { break }`, and long-form storage now checks `if iszero(gt(shr(8, packed), i)) { break }` before loading bytes.
- Regression trigger shape: a `BytesStore` using `LibBytes.setCalldata` stores 32 bytes with byte 31 set to `0xbb`, shrinks to 31 bytes, and `uint8At(31)` must return zero; additional tests send calldata with dirty padding after short, spilled, and tagged-long values and require reads at length or beyond to return zero.
- Evidence reviewed: commit JSON, patches for both library copies, and added `BytesStore` plus `testUint8AtStaleByteAfterShrink`, dirty-padding tests, and `_storeWithDirtyPadding`.

## Vectorized/solady a07082e9

- Date: 2026-09-02.
- URL: https://github.com/Vectorized/solady/commit/a07082e9b5d33b7b66031cb3d9ef50ccf64124e5
- Changed library lines fingerprinted: `LazyShuffler.grow` adds `let o := shr(224, state)`, `let limit := or(0xfffe, mul(0xffff0000, gt(o, 0xfffe)))`, and rejects `if or(lt(n, o), gt(n, limit))`.
- Regression trigger shape: initialized shufflers with old length at or below 65534 must reject growth to 65535 because that crosses the entry-width boundary; growth to `n >= 2**32 - 1` must reject instead of silently truncating; growth within the same width remains allowed.
- Evidence reviewed: commit JSON, patches for both library copies, and updated or added tests around invalid grow length, width-boundary crossing, out-of-range lengths, same-width growth, wide-width growth, and no duplicates across grow.

## Vectorized/solady 2afba69b

- Date: 2026-09-02.
- URL: https://github.com/Vectorized/solady/commit/2afba69bf67b78dd4abeadcc696052b3a6f71499
- Changed documentation lines fingerprinted: `DynamicArrayLib` and generated variant add a note that capacity is a prime-checksummed word before the array, and calldata or `wrap` assignment to `data` can masquerade as capacity; `DynamicBufferLib` and generated variant add the same note for bytes buffers.
- Regression trigger shape: there is no code regression test because this is a documentation/advisory commit, not a code fix. The detector treats matching user `.data` assignment or `wrap` use as INFO only.
- Evidence reviewed: commit JSON and patches for `DynamicArrayLib.sol`, `DynamicBufferLib.sol`, and generated variants.

## OpenZeppelin/openzeppelin-contracts 9d0459ea

- Date: 2026-08-27.
- URL: https://github.com/OpenZeppelin/openzeppelin-contracts/commit/9d0459ea75673cd5890738a1fddb2b13f071f9e0
- Changed library lines fingerprinted: `sort(address[] memory array)` now calls `sort(_castToUint256Array(array), _addressLt);`, and `_addressLt(uint256 a, uint256 b)` returns `uint160(a) < uint160(b)`.
- Regression trigger shape: `testSortAddressDirty` dirties each `address[]` memory entry by OR-ing a per-entry nonzero mask into the unused upper 96 bits, calls `Arrays.sort(values)`, and asserts order by `uint160(values[i - 1]) <= uint160(values[i])`.
- Evidence reviewed: commit JSON, `Arrays.sol` patch, generator patch, changeset text, and the added `testSortAddressDirty`, `_assertSort(address[])`, and `_dirty(address[], uint256)` regression helpers.
