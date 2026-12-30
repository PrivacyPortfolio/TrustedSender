"""Event ids sort in the order they were made, also while the clock stands still, as some do for 16 milliseconds."""
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint

NOW = 1_800_000_000_000


class EventIds(unittest.TestCase):
    def test_in_order_while_the_clock_stands_still(self):
        ids = [idmint.mint_event_id(NOW)[0] for _ in range(2000)]
        self.assertEqual(ids, sorted(set(ids)))
        for i in ids:
            self.assertEqual((uuid.UUID(i).version, uuid.UUID(i).variant, idmint.event_id_time_ms(i)), (7, uuid.RFC_4122, NOW))

    def test_the_next_one_cannot_be_counted_out(self):
        ids = [uuid.UUID(idmint.mint_event_id(NOW + 1)[0]).int for _ in range(50)]
        self.assertGreater(len({b - a for a, b in zip(ids, ids[1:])}), 45)

    def test_when_the_random_bits_are_used_up(self):
        last = uuid.UUID(idmint.mint_event_id(NOW + 2)[0]).int | ((1 << 62) - 1)
        idmint._last = (NOW + 2, last)
        i = idmint.mint_event_id(NOW + 2)[0]
        self.assertEqual((uuid.UUID(i).version, uuid.UUID(i).variant, idmint.event_id_time_ms(i)), (7, uuid.RFC_4122, NOW + 2))
        self.assertNotEqual(uuid.UUID(i).int, last)

    def test_the_time_still_leads(self):
        later, earlier = idmint.mint_event_id(NOW + 9)[0], idmint.mint_event_id(NOW + 5)[0]
        self.assertLess(earlier, later)


if __name__ == "__main__":
    unittest.main()
