rule anchor_PASSWORD
{
  meta:
    anchor = "PASSWORD"
    bytes = 33
  strings:
    $a = { 45 6c 65 63 74 72 75 6d 43 74 72 6c 44 65 6d 6f 2d 63 30 64 64 37 65 35 36 38 62 33 37 63 37 33 63 }
  condition:
    $a
}

rule anchor_SEED_JOINED
{
  meta:
    anchor = "SEED_JOINED"
    bytes = 72
  strings:
    $a = { 66 6c 61 76 6f 72 20 74 72 69 6d 20 73 63 6f 72 70 69 6f 6e 20 74 6f 65 20 68 6f 63 6b 65 79 20 65 78 69 6c 65 20 77 69 73 65 20 66 75 72 79 20 74 68 69 73 20 66 69 6e 61 6c 20 6f 75 74 65 72 20 65 78 70 6c 61 69 6e }
  condition:
    $a
}

rule anchor_ONCHAIN_ZPRV
{
  meta:
    anchor = "ONCHAIN_ZPRV"
    bytes = 111
  strings:
    $a = { 7a 70 72 76 41 61 45 62 6a 4c 6f 59 73 6a 7a 6d 79 70 4e 58 55 41 71 71 34 70 65 7a 32 54 31 35 36 37 36 70 54 72 72 71 45 58 35 66 58 6f 45 6f 5a 75 47 37 4a 31 75 58 57 75 33 71 4a 6e 35 69 45 6a 4e 54 68 75 6b 41 4e 31 74 33 4e 34 5a 36 64 45 69 73 47 57 37 43 44 59 36 48 33 59 46 4c 76 79 34 42 61 6d 43 6b 4a 5a 50 31 4e 47 4b }
  condition:
    $a
}

rule anchor_ZPUB
{
  meta:
    anchor = "ZPUB"
    bytes = 111
  strings:
    $a = { 7a 70 75 62 36 6f 44 78 38 72 4c 53 69 37 5a 35 43 4a 53 7a 61 43 4e 71 52 78 62 69 61 55 71 5a 56 5a 70 66 71 35 6e 53 32 75 56 48 36 38 6d 6e 53 68 62 46 71 5a 44 6e 34 68 4e 4b 41 33 66 4b 34 62 61 4e 38 44 79 55 70 37 52 75 74 47 43 79 45 7a 33 72 33 69 75 74 38 6d 71 55 43 62 4b 48 79 6e 73 48 46 6f 6d 64 6a 64 54 33 6f 43 44 }
  condition:
    $a
}

rule anchor_LIGHTNING_ZPRV
{
  meta:
    anchor = "LIGHTNING_ZPRV"
    bytes = 111
  strings:
    $a = { 7a 70 72 76 41 62 41 70 4e 34 75 71 6b 38 77 6a 66 73 77 62 75 36 6b 75 78 57 77 31 66 56 62 46 66 66 4b 58 33 38 4e 68 61 65 6a 73 6a 36 72 59 66 45 79 69 6d 31 33 48 34 37 36 76 79 33 38 38 50 59 58 75 78 4c 64 55 58 6e 64 31 67 55 47 47 36 51 66 45 61 38 68 42 37 48 31 45 77 66 50 68 76 52 4b 79 67 43 37 72 48 51 43 75 52 6b 65 }
  condition:
    $a
}
