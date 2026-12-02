# Laboratory Work no. 2 - Cryptanalysis of monoalphabetic ciphers

Variant 8. The intercepted ciphertext is in `ciphertext.txt`. It was obtained with a
monoalphabetic cipher over an English text (only letters were encrypted).

The program `frequency_analysis.py`:
1. counts the frequency of every letter in the ciphertext and compares it with the English frequencies (Table 2.2);
2. shows the substitutions step by step (like in example 2.3): the letters already found are written in lowercase, the others stay uppercase;
3. prints the decrypted message and the reconstructed key.

## How to run

```
python frequency_analysis.py
```

Press Enter to go to the next step.

## Result

The text is about the cipher disk of Leon Battista Alberti ("Only after he had explained how ciphers are solved...").

Reconstructed key:

```
Plain:  a b c d e f g h i j k l m n o p q r s t u v w x y z
Cipher: T A H O V C J Q X E L S Z G N U B I P W D K R Y F M
```
