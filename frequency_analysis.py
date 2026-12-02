# Laboratory Work no. 2 - Cryptanalysis of monoalphabetic ciphers
# Variant 8 - breaking the cipher with frequency analysis (English text)
# Only the letters were encrypted, the other characters stay the same.

LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# frequency of letters in English (%), from Table 2.2
ENGLISH_FREQ = {
    "A": 8.17, "B": 1.49, "C": 2.78, "D": 4.25, "E": 12.70, "F": 2.23, "G": 2.01,
    "H": 6.09, "I": 6.97, "J": 0.15, "K": 0.77, "L": 4.03, "M": 2.41, "N": 6.75,
    "O": 7.51, "P": 1.93, "Q": 0.09, "R": 5.99, "S": 6.33, "T": 9.06, "U": 2.76,
    "V": 0.98, "W": 2.36, "X": 0.15, "Y": 1.97, "Z": 0.07
}

# the substitutions found step by step (cipher letter -> plain letter)
# each step has an explanation of why we chose these letters
STEPS = [
    ("The most frequent letters in the ciphertext are V (13.7%) and W (11.3%).\n"
     "In English the most frequent letters are E (12.7%) and T (9.06%),\n"
     "so we suppose that V -> e and W -> t.",
     {"V": "e", "W": "t"}),

    ("The word 'tQe' appears 64 times in the text. The most common 3-letter\n"
     "word in English is 'the', so Q -> h.",
     {"Q": "h"}),

    ("T is the third most frequent letter (7.7%) and it appears 9 times as a\n"
     "word made of one letter. In English the one-letter words are 'a' and 'I',\n"
     "so T -> a. Now the word 'aGO' appears 18 times, it must be 'and',\n"
     "so G -> n and O -> d.",
     {"T": "a", "G": "n", "O": "d"}),

    ("The two-letter word 'Xn' appears 19 times, it is probably 'in', so X -> i.\n"
     "Then 'thiP' (11 times) must be 'this', so P -> s.",
     {"X": "i", "P": "s"}),

    ("The two-letter word 'NC' is the second most common word (24 times).\n"
     "The word 'tN' must be 'to', so N -> o, and then 'oC' is 'of', so C -> f.",
     {"N": "o", "C": "f"}),

    ("The word 'aIe' can be 'are', so I -> r.\n"
     "Then the word 'SetteIs' (8 times) becomes 'Setters', which is 'letters',\n"
     "so S -> l.",
     {"I": "r", "S": "l"}),

    ("The word 'HiUher' appears many times, it is 'cipher', so H -> c and U -> p.\n"
     "After this the word 'cipherteYt' appears 4 times, it is 'ciphertext', so Y -> x.",
     {"H": "c", "U": "p", "Y": "x"}),

    ("The word 'Rith' is 'with', so R -> w.\n"
     "The word 'ADt' (4 times) can be 'but', so A -> b and D -> u.\n"
     "This is confirmed by the name 'alberti' which appears 6 times.",
     {"R": "w", "A": "b", "D": "u"}),

    ("The word 'ZoKable' is 'movable', so Z -> m and K -> v.\n"
     "The word 'disL' is 'disk', so L -> k.\n"
     "The word 'larJer' is 'larger', so J -> g.",
     {"Z": "m", "K": "v", "L": "k", "J": "g"}),

    ("The last letters are rare ones:\n"
     "'maF' is 'may', so F -> y.\n"
     "'eBual' is 'equal', so B -> q.\n"
     "'signaliMed' is 'signalized', so M -> z.\n"
     "'E, u, and w were not in his alphabet' -> the missing letters of the\n"
     "latin alphabet of Alberti are j, u, w, so E -> j.",
     {"F": "y", "B": "q", "M": "z", "E": "j"}),
]


def read_ciphertext(file_name):
    f = open(file_name, "r", encoding="utf-8")
    text = f.read()
    f.close()
    return text


def count_letters(text):
    counts = {}
    for letter in LETTERS:
        counts[letter] = 0
    for ch in text.upper():
        if ch in counts:
            counts[ch] = counts[ch] + 1
    return counts


def print_frequency_table(counts):
    total = sum(counts.values())
    print("Total number of letters:", total)
    print("\nFrequency of letters in the ciphertext (alphabetical order):")
    print("Letter  Count  Percent")
    for letter in LETTERS:
        percent = counts[letter] * 100 / total
        print(letter.rjust(4), str(counts[letter]).rjust(8), ("%.2f" % percent).rjust(8))

    # sort the letters by frequency, from the biggest to the smallest
    cipher_sorted = sorted(LETTERS, key=lambda x: counts[x], reverse=True)
    english_sorted = sorted(LETTERS, key=lambda x: ENGLISH_FREQ[x], reverse=True)

    print("\nLetters sorted by frequency:")
    print("Ciphertext            |  English language")
    for i in range(26):
        c = cipher_sorted[i]
        e = english_sorted[i]
        percent = counts[c] * 100 / total
        bar = "#" * int(percent)
        print(c, ("%.2f" % percent).rjust(6), bar.ljust(14), "| ", e, ("%.2f" % ENGLISH_FREQ[e]).rjust(6))


def apply_key(text, key):
    # letters that are already found are written with lowercase,
    # the letters that are not found yet stay uppercase (like in the example 2.3)
    result = ""
    for ch in text.upper():
        if ch in key:
            result = result + key[ch]
        else:
            result = result + ch
    return result


def final_text(text, key):
    # the final decryption keeps the uppercase/lowercase of the original text
    result = ""
    for ch in text:
        if ch.upper() in key:
            plain = key[ch.upper()]
            if ch.isupper():
                plain = plain.upper()
            result = result + plain
        else:
            result = result + ch
    return result


def print_key_table(key):
    # the reconstructed alphabet (like table 2.5): plain letter and the cipher letter for it
    plain_line = "Plain:  "
    cipher_line = "Cipher: "
    for p in LETTERS.lower():
        c = "?"
        for cipher_letter in key:
            if key[cipher_letter] == p:
                c = cipher_letter
        plain_line = plain_line + p + " "
        cipher_line = cipher_line + c + " "
    print(plain_line)
    print(cipher_line)


def main():
    text = read_ciphertext("ciphertext.txt")
    print("Intercepted ciphertext:\n")
    print(text)

    counts = count_letters(text)
    print_frequency_table(counts)

    key = {}
    step = 1
    for explanation, substitutions in STEPS:
        input("\nPress Enter for the next step...")
        print("\n========== Step", step, "==========")
        print(explanation)
        for c in substitutions:
            key[c] = substitutions[c]
        print("Substitutions found until now:", len(key), "of 26")
        print()
        print(apply_key(text, key))
        step = step + 1

    print("\n========== Decrypted message ==========")
    print(final_text(text, key))

    print("\nReconstructed key (Table 2.5):")
    print_key_table(key)


if __name__ == "__main__":
    main()
