/**
 * Guards a loader whose requests can finish out of order, so a slow answer for
 * the previous case is never shown under the current one. Call the returned
 * function when a request starts; what it gives back tells whether that request
 * is still the newest.
 */
export function latestOnly(): () => () => boolean {
  let newest = 0;
  return () => {
    const mine = ++newest;
    return () => mine === newest;
  };
}
