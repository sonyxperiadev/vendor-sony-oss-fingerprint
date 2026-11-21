/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <stop_token>
#include <thread>

namespace aidl::android::hardware::biometrics::fingerprint {

/**
 * Runs posted tasks one after the other on a single thread. Binder calls only post
 * work here, so they return immediately while the sensor is busy.
 */
class WorkerThread {
   public:
    WorkerThread() : mThread([this](std::stop_token stop) { Run(stop); }) {
    }

    /** std::jthread stops and joins the thread when it is destroyed, see Stop(). */
    ~WorkerThread() = default;

    WorkerThread(const WorkerThread &)            = delete;
    WorkerThread &operator=(const WorkerThread &) = delete;

    /** Queues 'task'. Ignored after Stop(). */
    void Post(std::function<void()> task) {
        {
            /*
             * Checked under mMutex: a task that gets in here is seen by Run() before it can
             * decide that the queue is empty and return.
             */
            std::lock_guard lock(mMutex);
            if (mThread.get_stop_token().stop_requested())
                return;

            mQueue.push_back(std::move(task));
        }

        mCv.notify_one();
    }

    /** Finishes the tasks that are already queued, then joins the thread. */
    void Stop() {
        mThread.request_stop();
        if (mThread.joinable())
            mThread.join();
    }

   private:
    /** Runs the queued tasks until a stop is requested and the queue is empty. */
    void Run(std::stop_token stop) {
        for (;;) {
            std::function<void()> task;
            {
                // Wakes up for a new task or for request_stop() (condition_variable_any).
                std::unique_lock lock(mMutex);
                mCv.wait(lock, stop, [this] { return !mQueue.empty(); });
                if (mQueue.empty())
                    return;  // stop requested and nothing left to do

                task = std::move(mQueue.front());
                mQueue.pop_front();
            }

            task();
        }
    }

    std::mutex mMutex;
    std::condition_variable_any mCv;
    std::deque<std::function<void()>> mQueue;
    std::jthread mThread;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint
