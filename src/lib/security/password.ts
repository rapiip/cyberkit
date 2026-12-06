import { zxcvbn, zxcvbnOptions } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';

export {
  checkPwnedPassword,
  findPwnedSuffix,
  generatePassphrase,
  generatePassword,
  passphraseEntropyBits,
  passwordEntropyBits,
  passwordPoolSize,
  secureRandomInt,
  sha1RangeParts,
  type PasswordCategoryOptions,
  type PwnedRangeEntry,
} from './password-core';
export { estimatePasswordStrengthAsync } from './zxcvbn-loader';

zxcvbnOptions.setOptions({
  dictionary: {
    ...zxcvbnCommonPackage.dictionary,
    ...zxcvbnEnPackage.dictionary,
  },
  graphs: zxcvbnCommonPackage.adjacencyGraphs,
  translations: zxcvbnEnPackage.translations,
});

export function estimatePasswordStrength(password: string) {
  return zxcvbn(password);
}
