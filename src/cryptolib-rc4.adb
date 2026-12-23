with CryptoLib.Secure_Wipe;

package body CryptoLib.RC4 is

   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Offset;

   type State_Array is array (Ada.Streams.Stream_Element) of Ada.Streams.Stream_Element;

   function Apply
     (Key_Data : Ada.Streams.Stream_Element_Array;
      Input    : Ada.Streams.Stream_Element_Array;
      Output   : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status
   is
      S    : State_Array;
      I, J : Ada.Streams.Stream_Element := 0;
      T    : Ada.Streams.Stream_Element;
      Key_Length : constant Ada.Streams.Stream_Element_Offset := Key_Data'Length;
   begin
      if Key_Length not in 1 .. Max_Key_Length or else Output'Length /= Input'Length then
         Output := [others => 0];
         return CryptoLib.Errors.Authentication_Failed;
      end if;
      for K in S'Range loop
         S (K) := K;
      end loop;
      --  Key schedule (KSA).
      for K in S'Range loop
         J := J + S (K) + Key_Data (Key_Data'First + Ada.Streams.Stream_Element_Offset (K) mod Key_Length);
         T := S (K);
         S (K) := S (J);
         S (J) := T;
      end loop;
      --  Keystream (PRGA).
      J := 0;
      for K in Input'Range loop
         I := I + 1;
         J := J + S (I);
         T := S (I);
         S (I) := S (J);
         S (J) := T;
         Output (Output'First + (K - Input'First)) := Input (K) xor S (S (I) + S (J));
      end loop;
      CryptoLib.Secure_Wipe.Wipe (S'Address, S'Size / 8);
      I := 0;
      J := 0;
      T := 0;
      return CryptoLib.Errors.Ok;
   end Apply;

end CryptoLib.RC4;
