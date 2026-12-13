"""Worker-local wakeups are hints only. The committed job row is authoritative."""
import asyncio
import gc
import unittest

from app import local_jobs as jobs


class WakeupTests(unittest.IsolatedAsyncioTestCase):
    async def test_notification_between_subscribe_and_query(self):
        signal = jobs._listen("job", "a")
        self.assertIs(signal, jobs._listen("job", "a"))
        other = jobs._listen("device", "a")
        jobs._notify("job", "a")
        self.assertTrue(signal.is_set())
        self.assertFalse(other.is_set())
        self.assertFalse(jobs._listen("job", "a").is_set())

    async def test_worker_without_signal_polls_again(self):
        signal = jobs._listen("job", "b")
        await asyncio.wait_for(jobs._wait_for_commit(signal, .005), 1)
        self.assertFalse(signal.is_set())
        jobs._notify("job", "b")
        self.assertTrue(signal.is_set())

    async def test_waiter_removed_on_cancellation(self):
        async def poll():
            await jobs._wait_for_commit(jobs._listen("device", "c"), 1)
        task = asyncio.create_task(poll())
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        del task
        await asyncio.sleep(0)
        gc.collect()
        self.assertNotIn((asyncio.get_running_loop(), "device", "c"), jobs._waiters)


if __name__ == "__main__":
    unittest.main()
