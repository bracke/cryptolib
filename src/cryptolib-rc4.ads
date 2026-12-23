with Ada.Streams;

with CryptoLib.Errors;

--  @summary RC4 (ARCFOUR), for reading legacy formats only.
--  @description
--  RC4 is broken as a cipher: its keystream is biased and related keys leak.
--  It is here because old file formats still in circulation, such as PDF's
--  standard security handler revisions 2 to 4, encrypt with it, and reading
--  such a file means decrypting RC4. Do not use it to protect new data.
--  RC4 indexes its state with secret-dependent values, so it is not
--  constant-time (see SECURITY.md).
package CryptoLib.RC4 is
   pragma Preelaborate;

   Max_Key_Length : constant := 256;
   --  RC4 accepts keys of 1 to 256 bytes.

   --  XOR Input with the RC4 keystream of Key_Data, from its start, into
   --  Output. Encryption and decryption are the same operation. The key
   --  schedule is wiped before returning.
   --  @param Key_Data the key, 1 to Max_Key_Length bytes
   --  @param Input    the bytes to encrypt or decrypt (may be empty)
   --  @param Output   receives the result; must have Input's length
   --  @return Ok on success; Authentication_Failed when the key length or
   --          Output's length is wrong, in which case Output is zeroed
   function Apply
     (Key_Data : Ada.Streams.Stream_Element_Array;
      Input    : Ada.Streams.Stream_Element_Array;
      Output   : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

end CryptoLib.RC4;
