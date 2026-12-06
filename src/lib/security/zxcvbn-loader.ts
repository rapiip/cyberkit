import type { ZxcvbnResult } from '@zxcvbn-ts/core';

let configuredPromise: Promise<(password: string) => ZxcvbnResult> | null = null;

/**
 * Dynamically loads @zxcvbn-ts dictionaries on first use so the ~2 MB English
 * frequency lists do not inflate the initial bundle for unrelated tools.
 */
async function loadZxcvbn(): Promise<(password: string) => ZxcvbnResult> {
  if (!configuredPromise) {
    configuredPromise = Promise.all([
      import('@zxcvbn-ts/core'),
      import('@zxcvbn-ts/language-common'),
      import('@zxcvbn-ts/language-en'),
    ]).then(([core, commonPkg, enPkg]) => {
      core.zxcvbnOptions.setOptions({
        dictionary: {
          ...commonPkg.dictionary,
          ...enPkg.dictionary,
        },
        graphs: commonPkg.adjacencyGraphs,
        translations: enPkg.translations,
      });
      return core.zxcvbn;
    });
  }
  return configuredPromise;
}

export async function estimatePasswordStrengthAsync(password: string): Promise<ZxcvbnResult> {
  const runZxcvbn = await loadZxcvbn();
  return runZxcvbn(password);
}
